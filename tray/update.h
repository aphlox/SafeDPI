// In-app update for the tray: asks GitHub for the latest release, downloads its MSI, checks the SHA256
// that GitHub reports for the file, and runs it with msiexec (one UAC prompt, small progress bar).
// Only HTTPS to api.github.com / github.com; nothing is sent except a normal web request.
// The hash comes from the same GitHub account as the file: it catches broken downloads, not a stolen account.
// That is why an update is never installed without the user asking for it.
#pragma once
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <shellapi.h>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "bcrypt.lib")

#define SAFEDPI_STR2(x) #x
#define SAFEDPI_STR(x) SAFEDPI_STR2(x)
static const char* APP_VERSION = SAFEDPI_STR(SAFEDPI_VERSION);

struct Release { std::string version, sha256; };

// "1.2.3" only: digits and exactly two dots. The value ends up in a URL and a file name.
static bool parse_version(const std::string& s, unsigned v[3])
{
    int part = 0, digits = 0; v[0] = v[1] = v[2] = 0;
    for (char c : s) {
        if (c >= '0' && c <= '9') { if (++digits > 5) return false; v[part] = v[part] * 10 + (c - '0'); }
        else if (c == '.' && digits && part < 2) { part++; digits = 0; }
        else return false;
    }
    return part == 2 && digits;
}

static bool is_newer(const std::string& a, const std::string& b)
{
    unsigned x[3], y[3];
    if (!parse_version(a, x) || !parse_version(b, y)) return false;
    for (int i = 0; i < 3; i++) if (x[i] != y[i]) return x[i] > y[i];
    return false;
}

static bool https_get(const wchar_t* host, const std::wstring& path, size_t limit, std::vector<BYTE>& out)
{
    out.clear();
    bool ok = false;
    HINTERNET s = WinHttpOpen(L"SafeDPI-tray", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, nullptr, nullptr, 0);
    if (!s) return false;
    WinHttpSetTimeouts(s, 10000, 10000, 15000, 30000);
    HINTERNET c = WinHttpConnect(s, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    // default redirect policy: never from https to http
    HINTERNET r = c ? WinHttpOpenRequest(c, L"GET", path.c_str(), nullptr, nullptr, nullptr, WINHTTP_FLAG_SECURE) : nullptr;
    DWORD status = 0, len = sizeof status;
    if (r && WinHttpSendRequest(r, nullptr, 0, nullptr, 0, 0, 0) && WinHttpReceiveResponse(r, nullptr) &&
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr, &status, &len, nullptr) && status == 200) {
        BYTE buf[16384]; DWORD n = 0;
        while ((ok = WinHttpReadData(r, buf, sizeof buf, &n) != FALSE) && n) {
            if (out.size() + n > limit) { ok = false; break; }
            out.insert(out.end(), buf, buf + n);
        }
    }
    if (r) WinHttpCloseHandle(r);
    if (c) WinHttpCloseHandle(c);
    WinHttpCloseHandle(s);
    return ok && !out.empty();
}

// value of "key":"..." at or after pos. Quotes inside JSON strings are escaped, so release notes cannot fake a key.
static std::string json_string(const std::string& j, const std::string& key, size_t pos, size_t* at = nullptr)
{
    std::string k = "\"" + key + "\"";
    size_t p = j.find(k, pos);
    if (p == std::string::npos) return "";
    p += k.size();
    while (p < j.size() && (j[p] == ' ' || j[p] == ':')) p++;
    if (p >= j.size() || j[p] != '"') return "";
    size_t e = j.find('"', ++p);
    if (e == std::string::npos) return "";
    if (at) *at = e;
    return j.substr(p, e - p);
}

static std::string msi_name(const std::string& version) { return "SafeDPI-" + version + ".msi"; }

static bool fetch_latest(Release& rel)
{
    std::vector<BYTE> b;
    if (!https_get(L"api.github.com", L"/repos/aphlox/SafeDPI/releases/latest", 2u << 20, b)) return false;
    std::string j(b.begin(), b.end());
    std::string tag = json_string(j, "tag_name", 0);
    unsigned v[3];
    if (tag.size() < 2 || tag[0] != 'v' || !parse_version(tag.substr(1), v)) return false;
    rel.version = tag.substr(1);
    rel.sha256.clear();
    // find the asset by name, then its digest (before the next asset's download URL ends)
    size_t pos = j.find("\"assets\"");
    while (pos != std::string::npos) {
        size_t at = 0;
        std::string name = json_string(j, "name", pos, &at);
        if (name.empty()) break;
        if (name == msi_name(rel.version)) {
            size_t end = j.find("\"browser_download_url\"", at);
            size_t dat = 0;
            std::string d = json_string(j, "digest", at, &dat);
            if (dat < end && d.size() == 71 && d.compare(0, 7, "sha256:") == 0) rel.sha256 = d.substr(7);
            break;
        }
        pos = at;
    }
    return true;
}

static std::string sha256_of(HANDLE f)
{
    BCRYPT_ALG_HANDLE a = nullptr; BCRYPT_HASH_HANDLE h = nullptr;
    BYTE d[32]; std::string hex;
    if (BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) return "";
    if (!BCryptCreateHash(a, &h, nullptr, 0, nullptr, 0, 0)) {
        BYTE buf[16384]; DWORD n; bool ok = true;
        SetFilePointer(f, 0, nullptr, FILE_BEGIN);
        while ((ok = ReadFile(f, buf, sizeof buf, &n, nullptr) != FALSE) && n) BCryptHashData(h, buf, n, 0);
        if (ok && !BCryptFinishHash(h, d, 32, 0))
            for (BYTE x : d) { hex += "0123456789abcdef"[x >> 4]; hex += "0123456789abcdef"[x & 15]; }
        BCryptDestroyHash(h);
    }
    BCryptCloseAlgorithmProvider(a, 0);
    return hex;
}

static std::wstring widen(const std::string& s) { return std::wstring(s.begin(), s.end()); }   // ASCII only

static std::wstring update_dir()
{
    wchar_t t[MAX_PATH + 1];
    DWORD n = GetTempPathW(MAX_PATH + 1, t);
    return n ? std::wstring(t, n) + L"SafeDPI-update" : L"";
}

static void clean_update_dir()
{
    std::wstring d = update_dir();
    if (d.empty()) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((d + L"\\SafeDPI-*.msi").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) { do DeleteFileW((d + L"\\" + fd.cFileName).c_str()); while (FindNextFileW(h, &fd)); FindClose(h); }
    RemoveDirectoryW(d.c_str());
}

enum UpdateResult { UPD_OK, UPD_CANCELLED, UPD_DOWNLOAD, UPD_HASH, UPD_INSTALL };

// On success the installer closes this process and starts the new version, so this usually does not return.
static UpdateResult install_release(const Release& rel)
{
    if (rel.sha256.size() != 64) return UPD_HASH;
    std::string name = msi_name(rel.version);
    std::vector<BYTE> b;
    if (!https_get(L"github.com", widen("/aphlox/SafeDPI/releases/download/v" + rel.version + "/" + name), 64u << 20, b)) return UPD_DOWNLOAD;

    clean_update_dir();
    std::wstring dir = update_dir(), file = dir + L"\\" + widen(name);
    CreateDirectoryW(dir.c_str(), nullptr);
    HANDLE f = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return UPD_DOWNLOAD;
    DWORD n = 0;
    bool ok = WriteFile(f, b.data(), (DWORD)b.size(), &n, nullptr) && n == b.size();
    CloseHandle(f);
    if (!ok) return UPD_DOWNLOAD;

    // hash the file on disk and keep it open without write/delete sharing until msiexec is done,
    // so no other program can swap it between the check and the elevated install
    f = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return UPD_DOWNLOAD;
    if (_stricmp(sha256_of(f).c_str(), rel.sha256.c_str())) { CloseHandle(f); clean_update_dir(); return UPD_HASH; }

#ifdef SAFEDPI_UPDATE_DRYRUN
    CloseHandle(f);
    return UPD_OK;
#else
    wchar_t sys[MAX_PATH]; GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring exe = std::wstring(sys) + L"\\msiexec.exe", args = L"/i \"" + file + L"\" /passive /norestart";
    SHELLEXECUTEINFOW si{ sizeof si };
    si.fMask = SEE_MASK_NOCLOSEPROCESS; si.lpFile = exe.c_str(); si.lpParameters = args.c_str(); si.nShow = SW_SHOWNORMAL;
    DWORD rc = ERROR_INSTALL_FAILURE;
    if (ShellExecuteExW(&si) && si.hProcess) {
        WaitForSingleObject(si.hProcess, INFINITE);
        GetExitCodeProcess(si.hProcess, &rc);
        CloseHandle(si.hProcess);
    }
    CloseHandle(f);
    clean_update_dir();
    if (rc == ERROR_SUCCESS || rc == ERROR_SUCCESS_REBOOT_REQUIRED) return UPD_OK;
    return rc == ERROR_INSTALL_USEREXIT || rc == ERROR_CANCELLED ? UPD_CANCELLED : UPD_INSTALL;
#endif
}
