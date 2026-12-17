// SafeDPI tray: system tray icon to turn the SafeDPI service on and off.
// Green = on, grey = off, yellow = starting/stopping, red = service not installed.
// The installer grants interactive users start/stop rights on the service,
// so no UAC prompt is needed; if that right is missing it falls back to an elevated sc.exe.
// "Ayarlar" writes fixed choices to %ProgramData%\SafeDPI\config.ini and restarts the service.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include <cstdio>
#include <string>
#include "update.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

static const wchar_t* SVC = L"SafeDPI";
static const UINT WM_TRAY = WM_APP + 1;
static const UINT WM_APPLIED = WM_APP + 2, WM_CHECKED = WM_APP + 3, WM_UPDATED = WM_APP + 4;
static const UINT_PTR TIMER_POLL = 1, TIMER_UPDATE = 2;
enum { ID_ON = 100, ID_OFF, ID_LOG, ID_EXIT, ID_DEFAULTS, ID_CHECK, ID_UPDATE, ID_AUTOCHECK, ID_SETTING = 200 };

// One menu entry = one fixed value. The service accepts only these values (load_tray_settings in safedpi.cpp).
struct Choice { const wchar_t *key, *value, *label; };
static const Choice CHOICES[] = {
    { L"scope", L"discord", L"Yalnızca Discord (önerilen)" },
    { L"scope", L"all",     L"Tüm HTTPS siteleri" },
    { L"dns",   L"cloudflare", L"Cloudflare 1.1.1.1, şifreli (varsayılan)" },
    { L"dns",   L"yandex",  L"Yandex 77.88.8.8:1253" },
    { L"dns",   L"opendns", L"OpenDNS 208.67.222.222:443" },
    { L"dns",   L"off",     L"Kapalı" },
    { L"split", L"1",       L"1. bayt" },
    { L"split", L"2",       L"2. bayt (varsayılan)" },
    { L"split", L"3",       L"3. bayt" },
    { L"split", L"5",       L"5. bayt" },
    { L"fake",  L"none",    L"Kapalı (varsayılan)" },
    { L"fake",  L"ttl",     L"Düşük TTL (otomatik)" },
    { L"fake",  L"badseq",  L"Hatalı sıra numarası" },
};
struct Toggle { const wchar_t *key, *label; bool def; };
static const Toggle TOGGLES[] = {
    { L"reverse", L"Parçaları ters sırada gönder", true },
    { L"http",    L"HTTP (port 80) isteklerini de böl", false },
    { L"verbose", L"Ayrıntılı kayıt", false },
};
static const int N_CHOICES = sizeof CHOICES / sizeof *CHOICES, N_TOGGLES = sizeof TOGGLES / sizeof *TOGGLES;
static volatile LONG g_applying = 0;

static Release g_new;                 // newer release found (UI thread only); empty version = none
static volatile LONG g_upd_busy = 0;  // a check or an update is running
static bool g_balloon_is_update = false;

static HWND g_hwnd;
static NOTIFYICONDATAW g_nid;
static HICON g_icons[4];          // 0 off, 1 on, 2 pending, 3 missing
static DWORD g_last = 0xffffffff;

static HICON make_dot_icon(COLORREF fill)
{
    const int S = 16;
    HDC screen = GetDC(nullptr);
    HDC dc = CreateCompatibleDC(screen);
    BITMAPV5HEADER bi{}; bi.bV5Size = sizeof bi; bi.bV5Width = S; bi.bV5Height = -S; bi.bV5Planes = 1;
    bi.bV5BitCount = 32; bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00ff0000; bi.bV5GreenMask = 0x0000ff00; bi.bV5BlueMask = 0x000000ff; bi.bV5AlphaMask = 0xff000000;
    void* bits = nullptr;
    HBITMAP color = CreateDIBSection(screen, (BITMAPINFO*)&bi, DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, screen);
    DWORD* px = (DWORD*)bits;
    BYTE r = GetRValue(fill), g = GetGValue(fill), b = GetBValue(fill);
    for (int y = 0; y < S; y++) for (int x = 0; x < S; x++) {
        float dx = x + 0.5f - S / 2.0f, dy = y + 0.5f - S / 2.0f;
        float d = dx * dx + dy * dy;
        float a = d <= 36.0f ? 1.0f : d <= 49.0f ? (49.0f - d) / 13.0f : 0.0f;   // radius ~6.5 with soft edge
        BYTE A = (BYTE)(a * 255), shade = d <= 49.0f && d > 30.0f ? 40 : 0;     // darker rim
        BYTE R = (BYTE)(r > shade ? r - shade : 0), G = (BYTE)(g > shade ? g - shade : 0), B = (BYTE)(b > shade ? b - shade : 0);
        px[y * S + x] = ((DWORD)A << 24) | ((DWORD)(R * a) << 16) | ((DWORD)(G * a) << 8) | (DWORD)(B * a);
    }
    HBITMAP mask = CreateBitmap(S, S, 1, 1, nullptr);
    ICONINFO ii{ TRUE, 0, 0, mask, color };
    HICON ic = CreateIconIndirect(&ii);
    DeleteObject(color); DeleteObject(mask); DeleteDC(dc);
    return ic;
}

static DWORD query_state()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 0;
    SC_HANDLE s = OpenServiceW(scm, SVC, SERVICE_QUERY_STATUS);
    DWORD st = 0;
    if (s) { SERVICE_STATUS ss; if (QueryServiceStatus(s, &ss)) st = ss.dwCurrentState; CloseServiceHandle(s); }
    CloseServiceHandle(scm);
    return st;                                       // 0 = not installed
}

static void update_icon(bool force = false)
{
    DWORD st = query_state();
    if (st == g_last && !force) return;
    g_last = st;
    int idx; const wchar_t* tip;
    switch (st) {
    case SERVICE_RUNNING:  idx = 1; tip = L"SafeDPI: Açık"; break;
    case SERVICE_STOPPED:  idx = 0; tip = L"SafeDPI: Kapalı"; break;
    case 0:                idx = 3; tip = L"SafeDPI: hizmet kurulu değil"; break;
    default:               idx = 2; tip = L"SafeDPI: geçiş yapılıyor..."; break;
    }
    g_nid.hIcon = g_icons[idx];
    g_nid.uFlags = NIF_ICON | NIF_TIP;
    wcsncpy_s(g_nid.szTip, tip, _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

static void set_service(bool on)
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, SVC, on ? SERVICE_START : SERVICE_STOP) : nullptr;
    bool ok = false;
    if (s) {
        if (on) ok = StartServiceW(s, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
        else { SERVICE_STATUS ss; ok = ControlService(s, SERVICE_CONTROL_STOP, &ss) || GetLastError() == ERROR_SERVICE_NOT_ACTIVE; }
        CloseServiceHandle(s);
    }
    if (scm) CloseServiceHandle(scm);
    if (!ok) // no rights: ask for elevation once
        ShellExecuteW(nullptr, L"runas", L"sc.exe", on ? L"start SafeDPI" : L"stop SafeDPI", nullptr, SW_HIDE);
    update_icon();
}

static void open_log()
{
    ShellExecuteW(nullptr, L"open", L"C:\\ProgramData\\SafeDPI\\safedpi.log", nullptr, nullptr, SW_SHOWNORMAL);
}

static std::wstring data_file(const wchar_t* name)
{
    wchar_t dir[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", dir, MAX_PATH);
    return std::wstring(n && n < MAX_PATH ? dir : L"C:\\ProgramData") + L"\\SafeDPI\\" + name;
}

static std::wstring get_setting(const wchar_t* key)
{
    wchar_t v[32];
    GetPrivateProfileStringW(L"SafeDPI", key, L"", v, 32, data_file(L"config.ini").c_str());
    if (*v) return v;
    if (!wcscmp(key, L"scope")) return L"discord";
    if (!wcscmp(key, L"dns"))   return L"cloudflare";
    if (!wcscmp(key, L"split")) return L"2";
    if (!wcscmp(key, L"fake"))  return L"none";
    if (!wcscmp(key, L"update")) return L"1";
    for (auto& t : TOGGLES) if (!wcscmp(key, t.key)) return t.def ? L"1" : L"0";
    return L"";
}

// restart the service so it reads config.ini again (worker thread: the menu must not freeze)
static DWORD WINAPI restart_thread(LPVOID)
{
    bool ok = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, SVC, SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS) : nullptr;
    if (s) {
        SERVICE_STATUS ss{};
        ControlService(s, SERVICE_CONTROL_STOP, &ss);
        for (int i = 0; i < 100 && QueryServiceStatus(s, &ss) && ss.dwCurrentState != SERVICE_STOPPED; i++) Sleep(100);
        if (ss.dwCurrentState == SERVICE_STOPPED && StartServiceW(s, 0, nullptr)) {
            // it reports "running" before the driver is attached, so check that it stays up
            Sleep(1000);
            ok = QueryServiceStatus(s, &ss) && ss.dwCurrentState == SERVICE_RUNNING;
        }
        CloseServiceHandle(s);
    }
    if (scm) CloseServiceHandle(scm);
    PostMessageW(g_hwnd, WM_APPLIED, ok, 0);
    return 0;
}

// Notifications are for errors only: the icon colour and the menu already show the state.
static void error_balloon(const wchar_t* text)
{
    g_balloon_is_update = false;
    g_nid.uFlags = NIF_INFO;
    wcsncpy_s(g_nid.szInfoTitle, L"SafeDPI", _TRUNCATE);
    wcsncpy_s(g_nid.szInfo, text, _TRUNCATE);
    g_nid.dwInfoFlags = NIIF_ERROR | NIIF_NOSOUND;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

static void apply_settings()
{
    if (query_state() != SERVICE_RUNNING) return;   // saved; applies when SafeDPI is turned on
    InterlockedExchange(&g_applying, 1);
    HANDLE t = CreateThread(nullptr, 0, restart_thread, nullptr, 0, nullptr);
    if (t) CloseHandle(t); else InterlockedExchange(&g_applying, 0);
}

// value = nullptr and key = nullptr: back to defaults
static void change_setting(const wchar_t* key, const wchar_t* value)
{
    if (g_applying) return;
    if (!WritePrivateProfileStringW(L"SafeDPI", key, value, data_file(L"config.ini").c_str())) {
        MessageBoxW(nullptr, L"Ayar kaydedilemedi: C:\\ProgramData\\SafeDPI\\config.ini dosyasına yazılamıyor.", L"SafeDPI", MB_ICONERROR | MB_SETFOREGROUND);
        return;
    }
    apply_settings();
}

static void on_setting(int i)
{
    if (i < N_CHOICES) {
        const Choice& c = CHOICES[i];
        if (get_setting(c.key) == c.value) return;
        if (!wcscmp(c.key, L"scope") && !wcscmp(c.value, L"all") &&
            MessageBoxW(nullptr, L"SafeDPI bütün HTTPS sitelerinin bağlantı başlangıcını değiştirecek. Bankacılık gibi siteler de buna dahil olur ve bazıları sorun çıkarabilir.\n\nDevam edilsin mi?",
                        L"SafeDPI", MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2 | MB_SETFOREGROUND) != IDYES) return;
        change_setting(c.key, c.value);
    } else if (i < N_CHOICES + N_TOGGLES) {
        const wchar_t* key = TOGGLES[i - N_CHOICES].key;
        change_setting(key, get_setting(key) == L"1" ? L"0" : L"1");
    }
}

// ---------------------------------------------------------------- update

struct CheckResult { bool ok, manual; Release rel; };

static DWORD WINAPI check_thread(LPVOID manual)
{
    auto* r = new CheckResult{ false, manual != nullptr, {} };
    r->ok = fetch_latest(r->rel);
    if (!PostMessageW(g_hwnd, WM_CHECKED, 0, (LPARAM)r)) delete r;
    return 0;
}

static void start_check(bool manual)
{
    if (InterlockedCompareExchange(&g_upd_busy, 1, 0)) return;
    HANDLE t = CreateThread(nullptr, 0, check_thread, (LPVOID)(INT_PTR)manual, 0, nullptr);
    if (t) CloseHandle(t); else InterlockedExchange(&g_upd_busy, 0);
}

static DWORD WINAPI update_thread(LPVOID p)
{
    Release* rel = (Release*)p;
    UpdateResult r = install_release(*rel);
    delete rel;
    PostMessageW(g_hwnd, WM_UPDATED, r, 0);
    return 0;
}

static void start_update()
{
    if (g_new.version.empty() || InterlockedCompareExchange(&g_upd_busy, 1, 0)) return;
    Release* rel = new Release(g_new);
    HANDLE t = CreateThread(nullptr, 0, update_thread, rel, 0, nullptr);
    if (t) CloseHandle(t); else { delete rel; InterlockedExchange(&g_upd_busy, 0); }
}

static void on_checked(CheckResult* r)
{
    InterlockedExchange(&g_upd_busy, 0);
    bool newer = r->ok && is_newer(r->rel.version, APP_VERSION);
    if (r->ok) g_new = newer ? r->rel : Release{};
    std::wstring ver = widen(r->rel.version);
    if (r->manual) {
        if (!r->ok) MessageBoxW(nullptr, L"Güncelleme denetlenemedi. İnternet bağlantınızı kontrol edip yeniden deneyin.", L"SafeDPI", MB_ICONWARNING | MB_SETFOREGROUND);
        else if (!newer) MessageBoxW(nullptr, (L"SafeDPI güncel (" + widen(APP_VERSION) + L").").c_str(), L"SafeDPI", MB_ICONINFORMATION | MB_SETFOREGROUND);
        else if (MessageBoxW(nullptr, (L"SafeDPI " + ver + L" hazır (sizdeki: " + widen(APP_VERSION) + L"). Şimdi güncellensin mi?\n\nSafeDPI birkaç saniye kapanır, ayarlarınız korunur.").c_str(),
                             L"SafeDPI", MB_ICONQUESTION | MB_YESNO | MB_SETFOREGROUND) == IDYES) start_update();
    } else if (newer) {
        // one notification per version, also across logons
        wchar_t seen[32];
        std::wstring ini = data_file(L"config.ini");
        GetPrivateProfileStringW(L"SafeDPI", L"notified", L"", seen, 32, ini.c_str());
        if (ver != seen) {
            WritePrivateProfileStringW(L"SafeDPI", L"notified", ver.c_str(), ini.c_str());
            g_balloon_is_update = true;
            g_nid.uFlags = NIF_INFO;
            wcsncpy_s(g_nid.szInfoTitle, (L"SafeDPI " + ver + L" hazır").c_str(), _TRUNCATE);
            wcsncpy_s(g_nid.szInfo, L"Güncellemek için buraya ya da tray menüsündeki güncelle satırına tıklayın.", _TRUNCATE);
            g_nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
            Shell_NotifyIconW(NIM_MODIFY, &g_nid);
        }
    }
    delete r;
}

static void on_updated(int r)
{
    InterlockedExchange(&g_upd_busy, 0);
    const wchar_t* t = r == UPD_DOWNLOAD ? L"Güncelleme indirilemedi. Daha sonra yeniden deneyin."
                     : r == UPD_HASH     ? L"İndirilen dosya doğrulanamadı, güncelleme kurulmadı."
                     : r == UPD_INSTALL  ? L"Güncelleme kurulamadı, eski sürüm çalışmaya devam ediyor." : nullptr;
    if (t) error_balloon(t);
}

static HMENU settings_menu()
{
    HMENU m = CreatePopupMenu();
    const struct { const wchar_t *key, *title; } groups[] = {
        { L"scope", L"Kapsam" }, { L"dns", L"DNS yönlendirme" }, { L"split", L"Bölme konumu" }, { L"fake", L"Sahte ClientHello" } };
    for (auto& g : groups) {
        HMENU sub = CreatePopupMenu();
        std::wstring cur = get_setting(g.key);
        for (int i = 0; i < N_CHOICES; i++)
            if (!wcscmp(CHOICES[i].key, g.key)) {
                AppendMenuW(sub, MF_STRING, ID_SETTING + i, CHOICES[i].label);
                if (cur == CHOICES[i].value) CheckMenuRadioItem(sub, ID_SETTING + i, ID_SETTING + i, ID_SETTING + i, MF_BYCOMMAND);
            }
        AppendMenuW(m, MF_POPUP, (UINT_PTR)sub, g.title);
    }
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    for (int i = 0; i < N_TOGGLES; i++)
        AppendMenuW(m, MF_STRING | (get_setting(TOGGLES[i].key) == L"1" ? MF_CHECKED : 0), ID_SETTING + N_CHOICES + i, TOGGLES[i].label);
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (get_setting(L"update") == L"1" ? MF_CHECKED : 0), ID_AUTOCHECK, L"Güncellemeleri günde bir denetle");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, ID_DEFAULTS, L"Varsayılanlara dön");
    return m;
}

static void show_menu()
{
    DWORD st = query_state();
    HMENU m = CreatePopupMenu();
    const wchar_t* label = st == SERVICE_RUNNING ? L"Durum: Açık" : st == SERVICE_STOPPED ? L"Durum: Kapalı" : st == 0 ? L"Durum: hizmet kurulu değil" : L"Durum: geçiş yapılıyor";
    AppendMenuW(m, MF_STRING | MF_GRAYED, 0, (std::wstring(label) + L"   (SafeDPI " + widen(APP_VERSION) + L")").c_str());
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (st == SERVICE_STOPPED ? 0 : MF_GRAYED), ID_ON, L"Aç");
    AppendMenuW(m, MF_STRING | (st == SERVICE_RUNNING ? 0 : MF_GRAYED), ID_OFF, L"Kapat");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_POPUP | (st == 0 || g_applying ? MF_GRAYED : 0), (UINT_PTR)settings_menu(), L"Ayarlar");
    UINT busy = g_upd_busy ? MF_GRAYED : 0;
    if (!g_new.version.empty()) AppendMenuW(m, MF_STRING | busy, ID_UPDATE, (widen(g_new.version) + (busy ? L" sürümüne güncelleniyor..." : L" sürümüne güncelle")).c_str());
    else AppendMenuW(m, MF_STRING | busy, ID_CHECK, L"Güncellemeleri denetle");
    AppendMenuW(m, MF_STRING, ID_LOG, L"Kayıt dosyasını aç");
    AppendMenuW(m, MF_STRING, ID_EXIT, L"Simgeyi kapat (SafeDPI çalışmaya devam eder)");
    SetMenuDefaultItem(m, st == SERVICE_RUNNING ? ID_OFF : ID_ON, FALSE);
    POINT p; GetCursorPos(&p);
    SetForegroundWindow(g_hwnd);
    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, p.x, p.y, 0, g_hwnd, nullptr);
    PostMessageW(g_hwnd, WM_NULL, 0, 0);
    DestroyMenu(m);
}

static UINT g_taskbar_created;

static LRESULT CALLBACK wndproc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == g_taskbar_created) { Shell_NotifyIconW(NIM_ADD, &g_nid); update_icon(true); return 0; }
    switch (msg) {
    case WM_TRAY:
        if (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_CONTEXTMENU) show_menu();
        else if (LOWORD(lp) == WM_LBUTTONDBLCLK) { DWORD st = query_state(); if (st == SERVICE_RUNNING) set_service(false); else if (st == SERVICE_STOPPED) set_service(true); }
        else if (LOWORD(lp) == WM_LBUTTONUP) show_menu();
        else if (LOWORD(lp) == NIN_BALLOONUSERCLICK && g_balloon_is_update) start_update();
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_ON:  set_service(true); break;
        case ID_OFF: set_service(false); break;
        case ID_LOG: open_log(); break;
        case ID_EXIT: DestroyWindow(h); break;
        case ID_DEFAULTS: change_setting(nullptr, nullptr); break;
        case ID_CHECK:  start_check(true); break;
        case ID_UPDATE: start_update(); break;
        case ID_AUTOCHECK:   // tray-only setting, the service does not need a restart
            WritePrivateProfileStringW(L"SafeDPI", L"update", get_setting(L"update") == L"1" ? L"0" : L"1", data_file(L"config.ini").c_str());
            break;
        default: if (LOWORD(wp) >= ID_SETTING) on_setting(LOWORD(wp) - ID_SETTING);
        }
        return 0;
    case WM_TIMER:
        if (wp == TIMER_UPDATE) {
            SetTimer(h, TIMER_UPDATE, 24 * 3600 * 1000, nullptr);
            if (get_setting(L"update") == L"1") start_check(false);
        } else update_icon();
        return 0;
    case WM_CHECKED: on_checked((CheckResult*)lp); return 0;
    case WM_UPDATED: on_updated((int)wp); return 0;
    case WM_APPLIED:
        update_icon(true);
        InterlockedExchange(&g_applying, 0);
        if (!wp) error_balloon(L"SafeDPI yeni ayarlarla başlatılamadı. Ayrıntı kayıt dosyasında.");
        return 0;
    case WM_DESTROY: Shell_NotifyIconW(NIM_DELETE, &g_nid); PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

// At logon (--autostart from the Run key): turn SafeDPI back on if it is set to start automatically
// but is stopped. With Fast Startup, "Shut down" hibernates the kernel and services, so a service
// that was switched off before shutdown would otherwise stay off after the PC is turned on again.
// No UAC prompt here: the service DACL lets interactive users start it; if not, leave it.
static void autostart_service()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, SVC, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START) : nullptr;
    if (s) {
        BYTE buf[8192]; DWORD need = 0;
        auto* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf);
        SERVICE_STATUS ss{};
        if (QueryServiceConfigW(s, cfg, sizeof buf, &need) && cfg->dwStartType == SERVICE_AUTO_START &&
            QueryServiceStatus(s, &ss) && ss.dwCurrentState == SERVICE_STOPPED)
            StartServiceW(s, 0, nullptr);
        CloseServiceHandle(s);
    }
    if (scm) CloseServiceHandle(scm);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, LPWSTR cmdline, int)
{
    HANDLE mtx = CreateMutexW(nullptr, TRUE, L"Local\\SafeDPI_Tray");
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;
    if (cmdline && wcsstr(cmdline, L"--autostart")) autostart_service();

    g_icons[0] = make_dot_icon(RGB(140, 140, 140));
    g_icons[1] = make_dot_icon(RGB(40, 190, 70));
    g_icons[2] = make_dot_icon(RGB(235, 180, 30));
    g_icons[3] = make_dot_icon(RGB(210, 50, 50));
    g_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

    WNDCLASSW wc{}; wc.lpfnWndProc = wndproc; wc.hInstance = inst; wc.lpszClassName = L"SafeDPITray";
    RegisterClassW(&wc);
    g_hwnd = CreateWindowW(wc.lpszClassName, L"SafeDPI", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, inst, nullptr);

    g_nid.cbSize = sizeof g_nid;
    g_nid.hWnd = g_hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_nid.uCallbackMessage = WM_TRAY;
    g_nid.hIcon = g_icons[0];
    wcscpy_s(g_nid.szTip, L"SafeDPI");
    Shell_NotifyIconW(NIM_ADD, &g_nid);
    update_icon(true);
    SetTimer(g_hwnd, TIMER_POLL, 1500, nullptr);
    SetTimer(g_hwnd, TIMER_UPDATE, 60 * 1000, nullptr);   // first check a minute after logon, then daily
    clean_update_dir();

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    if (mtx) CloseHandle(mtx);
    return 0;
}
