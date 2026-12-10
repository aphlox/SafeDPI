// SafeDPI tray: system tray icon to turn the SafeDPI service on and off.
// Green = on, grey = off, yellow = starting/stopping, red = service not installed.
// The installer grants interactive users start/stop rights on the service,
// so no UAC prompt is needed; if that right is missing it falls back to an elevated sc.exe.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include <cstdio>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

static const wchar_t* SVC = L"SafeDPI";
static const UINT WM_TRAY = WM_APP + 1;
enum { ID_ON = 100, ID_OFF, ID_LOG, ID_EXIT };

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
    DWORD prev = g_last;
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
    if (prev != 0xffffffff && (st == SERVICE_RUNNING || st == SERVICE_STOPPED) && prev != st) {
        g_nid.uFlags |= NIF_INFO;
        wcsncpy_s(g_nid.szInfoTitle, L"SafeDPI", _TRUNCATE);
        wcsncpy_s(g_nid.szInfo, st == SERVICE_RUNNING ? L"Açıldı" : L"Kapatıldı", _TRUNCATE);
        g_nid.dwInfoFlags = NIIF_NONE | NIIF_NOSOUND;
    }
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

static void show_menu()
{
    DWORD st = query_state();
    HMENU m = CreatePopupMenu();
    const wchar_t* label = st == SERVICE_RUNNING ? L"Durum: Açık" : st == SERVICE_STOPPED ? L"Durum: Kapalı" : st == 0 ? L"Durum: hizmet kurulu değil" : L"Durum: geçiş yapılıyor";
    AppendMenuW(m, MF_STRING | MF_GRAYED, 0, label);
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING | (st == SERVICE_STOPPED ? 0 : MF_GRAYED), ID_ON, L"Aç");
    AppendMenuW(m, MF_STRING | (st == SERVICE_RUNNING ? 0 : MF_GRAYED), ID_OFF, L"Kapat");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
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
        return 0;
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_ON:  set_service(true); break;
        case ID_OFF: set_service(false); break;
        case ID_LOG: open_log(); break;
        case ID_EXIT: DestroyWindow(h); break;
        }
        return 0;
    case WM_TIMER: update_icon(); return 0;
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
    SetTimer(g_hwnd, 1, 1500, nullptr);

    MSG m;
    while (GetMessageW(&m, nullptr, 0, 0) > 0) { TranslateMessage(&m); DispatchMessageW(&m); }
    if (mtx) CloseHandle(mtx);
    return 0;
}
