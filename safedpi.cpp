// SafeDPI - GoodbyeDPI-style DPI bypass on top of WinpkFilter (ndisrd) instead of WinDivert.
// Why: PS Remote Play 9.x (Theia protector) kills itself when the WinDivert driver is loaded.
//      The WinpkFilter driver is not on its list (tested 09.12.2026).
//
// What it does (same idea as GoodbyeDPI "-5"):
//   * Outgoing TLS ClientHello (TCP/443): split the first data segment at byte N (default 2)
//     and send the pieces in reverse order; optionally send a fake ClientHello first
//     (low TTL = never reaches the server, or a bad sequence number = server ignores it).
//   * Optional: outgoing plain HTTP request (TCP/80) split the same way.
//   * Outgoing DNS (UDP/53) is answered over encrypted DNS (DoH) from 1.1.1.1. If that fails or is slow,
//     the query is redirected to a plain resolver on another port (default 77.88.8.8:1253) and the
//     answer is rewritten back.
//   * Everything else (games, UDP, other ports) is passed by the driver's static filter in the
//     kernel and never reaches this program.
//
// Usage:  safedpi.exe [options]            run in a console (Ctrl+C to stop)
//         safedpi.exe --install [options]  install + start as Windows service "SafeDPI"
//         safedpi.exe --uninstall          stop + remove the service
//         safedpi.exe --stop               stop a console instance cleanly
// Options:
//   --split N          split position in bytes (default 2, 0 = no split)
//   --no-reverse       send the pieces in normal order
//   --fake none|ttl|badseq   fake ClientHello mode (default none)
//   --fake-ttl N       fixed TTL for --fake ttl (default 0 = auto from SYN/ACK hop count)
//   --http             also split HTTP requests on port 80
//   --no-dns           do not redirect DNS
//   --dns IP:PORT      plain DNS target instead of encrypted 1.1.1.1 (e.g. 77.88.8.8:1253)
//   --domains a,b,c    only touch ClientHellos whose SNI ends with one of these
//                      (if the SNI is not in the first segment, the server IP decides: IPs are
//                       learned from DNS answers for these domains)
//   --log FILE         write a log file
//   -v                 verbose (log every modified packet)

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winhttp.h>
#include <sddl.h>
#include <tchar.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdarg>
#include <ctime>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <deque>

#include "ndis/include/Common.h"
#include "ndis/include/ndisapi.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "advapi32.lib")

// ---------------------------------------------------------------- config / log

enum FakeMode { FAKE_NONE, FAKE_TTL, FAKE_BADSEQ };

struct Config {
    int      split_pos = 2;
    bool     reverse   = true;
    FakeMode fake      = FAKE_NONE;
    int      fake_ttl  = 0;            // 0 = auto
    bool     http      = false;
    bool     dns       = true;
    bool     doh       = true;         // encrypted DNS to 1.1.1.1; dns_ip:dns_port is then the fallback
    uint32_t dns_ip    = 0;            // network order
    uint16_t dns_port  = 1253;         // host order
    std::vector<std::string> domains;
    std::string log_file;
    bool     verbose   = false;
};

static Config   g_cfg;
static FILE*    g_log = nullptr;
static HANDLE   g_stop = nullptr;
static bool     g_service = false;
static CRITICAL_SECTION g_log_cs;

static void logf(const char* fmt, ...)
{
    char msg[1024];
    va_list ap; va_start(ap, fmt); vsnprintf(msg, sizeof msg, fmt, ap); va_end(ap);
    SYSTEMTIME st; GetLocalTime(&st);
    char line[1200];
    snprintf(line, sizeof line, "%04d-%02d-%02d %02d:%02d:%02d %s\n", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, msg);
    EnterCriticalSection(&g_log_cs);
    if (!g_service) { fputs(line, stdout); fflush(stdout); }
    if (g_log) { fputs(line, g_log); fflush(g_log); }
    LeaveCriticalSection(&g_log_cs);
}

// ---------------------------------------------------------------- byte helpers

static inline uint16_t be16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t be32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void wr16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t* p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static uint32_t sum16(const uint8_t* p, size_t n, uint32_t s = 0)
{
    while (n > 1) { s += (uint32_t)((p[0] << 8) | p[1]); p += 2; n -= 2; }
    if (n) s += (uint32_t)(p[0] << 8);
    return s;
}
static uint16_t fold(uint32_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return (uint16_t)~s; }

// ip points at the IPv4 header; recompute IPv4 + TCP/UDP checksums completely
static void fix_checksums(uint8_t* ip)
{
    int ihl = (ip[0] & 0x0f) * 4;
    int total = be16(ip + 2);
    ip[10] = ip[11] = 0;
    wr16(ip + 10, fold(sum16(ip, ihl)));

    uint8_t proto = ip[9];
    uint8_t* l4 = ip + ihl;
    int l4len = total - ihl;
    int csoff;
    if (proto == IPPROTO_TCP) csoff = 16;
    else if (proto == IPPROTO_UDP) csoff = 6;
    else return;
    l4[csoff] = l4[csoff + 1] = 0;
    uint32_t s = sum16(ip + 12, 8);          // src + dst
    s += proto;
    s += (uint32_t)l4len;
    uint16_t c = fold(sum16(l4, l4len, s));
    if (proto == IPPROTO_UDP && c == 0) c = 0xffff;
    wr16(l4 + csoff, c);
}

static std::string ip_str(uint32_t net)
{
    const uint8_t* b = (const uint8_t*)&net;
    char s[32]; snprintf(s, sizeof s, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    return s;
}

// ---------------------------------------------------------------- TLS helpers

static bool is_client_hello(const uint8_t* p, int n)
{
    return n >= 6 && p[0] == 0x16 && p[1] == 0x03 && p[5] == 0x01;
}

// returns SNI host name if it is fully contained in this segment
static std::string find_sni(const uint8_t* p, int n)
{
    // record(5) handshake(4) version(2) random(32)
    int i = 5 + 4 + 2 + 32;
    if (i + 1 > n) return {};
    i += 1 + p[i];                                   // session id
    if (i + 2 > n) return {};
    i += 2 + be16(p + i);                            // cipher suites
    if (i + 1 > n) return {};
    i += 1 + p[i];                                   // compression
    if (i + 2 > n) return {};
    int ext_end = i + 2 + be16(p + i);
    i += 2;
    while (i + 4 <= n && i + 4 <= ext_end) {
        int type = be16(p + i), len = be16(p + i + 2);
        int body = i + 4;
        if (type == 0) {                             // server_name
            if (body + 5 > n) return {};
            int name_len = be16(p + body + 3);
            if (p[body + 2] != 0 || body + 5 + name_len > n) return {};
            return std::string((const char*)p + body + 5, name_len);
        }
        i = body + len;
    }
    return {};
}

static bool domain_match(const std::string& host)
{
    if (g_cfg.domains.empty()) return true;
    std::string h = host;
    std::transform(h.begin(), h.end(), h.begin(), ::tolower);
    for (auto& d : g_cfg.domains) {
        if (h == d) return true;
        if (h.size() > d.size() && h.compare(h.size() - d.size(), d.size(), d) == 0 && h[h.size() - d.size() - 1] == '.') return true;
    }
    return false;
}

// a syntactically valid ClientHello for www.w3.org (content only has to look real to the DPI box)
static std::vector<uint8_t> g_fake_ch;
static void build_fake_client_hello()
{
    const char* host = "www.w3.org";
    uint16_t hl = (uint16_t)strlen(host);
    std::vector<uint8_t> ext;
    auto put16 = [](std::vector<uint8_t>& v, uint16_t x) { v.push_back((uint8_t)(x >> 8)); v.push_back((uint8_t)x); };
    // server_name
    put16(ext, 0x0000); put16(ext, (uint16_t)(hl + 5)); put16(ext, (uint16_t)(hl + 3)); ext.push_back(0); put16(ext, hl);
    ext.insert(ext.end(), host, host + hl);
    // supported_groups x25519, secp256r1
    put16(ext, 0x000a); put16(ext, 6); put16(ext, 4); put16(ext, 0x001d); put16(ext, 0x0017);
    // signature_algorithms
    put16(ext, 0x000d); put16(ext, 8); put16(ext, 6); put16(ext, 0x0403); put16(ext, 0x0804); put16(ext, 0x0401);
    // supported_versions TLS1.3, TLS1.2
    put16(ext, 0x002b); put16(ext, 5); ext.push_back(4); put16(ext, 0x0304); put16(ext, 0x0303);
    // ALPN h2, http/1.1
    put16(ext, 0x0010); put16(ext, 14); put16(ext, 12); ext.push_back(2); ext.push_back('h'); ext.push_back('2');
    ext.push_back(8); const char* h11 = "http/1.1"; ext.insert(ext.end(), h11, h11 + 8);

    std::vector<uint8_t> hs;
    put16(hs, 0x0303);
    for (int k = 0; k < 32; k++) hs.push_back((uint8_t)(rand() & 0xff));     // random
    hs.push_back(32); for (int k = 0; k < 32; k++) hs.push_back((uint8_t)(rand() & 0xff)); // session id
    const uint16_t suites[] = { 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8 };
    put16(hs, (uint16_t)(sizeof suites));
    for (uint16_t s : suites) put16(hs, s);
    hs.push_back(1); hs.push_back(0);                                         // compression null
    put16(hs, (uint16_t)ext.size());
    hs.insert(hs.end(), ext.begin(), ext.end());

    std::vector<uint8_t>& out = g_fake_ch;
    out.clear();
    out.push_back(0x16); put16(out, 0x0301); put16(out, (uint16_t)(hs.size() + 4));
    out.push_back(0x01); out.push_back(0); put16(out, (uint16_t)hs.size());
    out.insert(out.end(), hs.begin(), hs.end());
}

// ---------------------------------------------------------------- state

struct DnsEntry { uint32_t orig_dst; ULONGLONG t; };
static std::unordered_map<uint16_t, DnsEntry> g_dns;      // key: local source port
static std::unordered_map<uint32_t, uint8_t>  g_hops;     // key: server ip (net order) -> hop count
static std::unordered_set<uint32_t>           g_target_ips; // IPs of the --domains hosts (from DNS answers / SNI)

// skip a (possibly compressed) DNS name; returns offset after it or -1; optionally decodes it
static int dns_name(const uint8_t* m, int len, int off, std::string* out)
{
    int jumps = 0, end = -1;
    while (off < len) {
        uint8_t l = m[off];
        if (l == 0) { return end >= 0 ? end : off + 1; }
        if ((l & 0xc0) == 0xc0) {
            if (off + 1 >= len || ++jumps > 16) return -1;
            if (end < 0) end = off + 2;
            off = ((l & 0x3f) << 8) | m[off + 1];
            continue;
        }
        if (off + 1 + l > len) return -1;
        if (out) { if (!out->empty()) *out += '.'; out->append((const char*)m + off + 1, l); }
        off += 1 + l;
    }
    return -1;
}

// learn A records of the listed domains from a DNS response
static void learn_dns_answer(const uint8_t* m, int len)
{
    if (len < 12 || !(m[2] & 0x80)) return;
    int qd = be16(m + 4), an = be16(m + 6);
    if (qd != 1 || an == 0) return;
    std::string qname;
    int off = dns_name(m, len, 12, &qname);
    if (off < 0 || !domain_match(qname)) return;
    off += 4;                                                // qtype + qclass
    int added = 0;
    for (int i = 0; i < an && off < len; i++) {
        off = dns_name(m, len, off, nullptr);
        if (off < 0 || off + 10 > len) return;
        int type = be16(m + off), rdlen = be16(m + off + 8);
        off += 10;
        if (off + rdlen > len) return;
        if (type == 1 && rdlen == 4) { uint32_t a; memcpy(&a, m + off, 4); if (g_target_ips.insert(a).second) added++; }
        off += rdlen;
    }
    if (added && g_cfg.verbose) logf("dns: %s -> %d new target IP(s), total %zu", qname.c_str(), added, g_target_ips.size());
}

static CNdisApi* g_api = nullptr;
static TCP_AdapterList g_adapters;
static std::vector<HANDLE> g_events;
static std::vector<HANDLE> g_adapter_handles;
static bool g_synack_filter = false;
static unsigned g_non_synack_seen = 0;

static unsigned long long g_cnt_split = 0, g_cnt_fake = 0, g_cnt_dns_out = 0, g_cnt_dns_in = 0;

// GoodbyeDPI's auto-ttl formula (autottl 1-4-10, min hops 3)
static int auto_fake_ttl(uint8_t nhops)
{
    const int a1 = 1, a2 = 4, maxttl = 10, minhops = 3;
    if (nhops <= a1 || nhops < minhops) return 0;
    int t = nhops - a2;
    if (t < a2 && nhops <= 9) t = nhops - a1 - (int)((a2 - a1) * ((float)nhops / 10));
    if (t > maxttl) t = maxttl;
    return t;
}

// ---------------------------------------------------------------- sending helpers

static void send_to_adapter(HANDLE adapter, INTERMEDIATE_BUFFER* buf)
{
    ETH_REQUEST req{};
    req.hAdapterHandle = adapter;
    req.EthPacket.Buffer = buf;
    g_api->SendPacketToAdapter(&req);
}

// Build one TCP segment from the original frame with payload [off, off+len) and an optional
// replacement payload; returns the new frame in out.
static void build_segment(const INTERMEDIATE_BUFFER& orig, int eth_len, int ihl, int thl,
                          const uint8_t* data, int len, uint32_t seq, int ttl, uint16_t ip_id,
                          INTERMEDIATE_BUFFER& out)
{
    memcpy(&out, &orig, offsetof(INTERMEDIATE_BUFFER, m_IBuffer));
    int hdr = eth_len + ihl + thl;
    memcpy(out.m_IBuffer, orig.m_IBuffer, hdr);
    memcpy(out.m_IBuffer + hdr, data, len);
    out.m_Length = hdr + len;
    uint8_t* ip = out.m_IBuffer + eth_len;
    uint8_t* tcp = ip + ihl;
    wr16(ip + 2, (uint16_t)(ihl + thl + len));
    wr16(ip + 4, ip_id);
    ip[6] &= 0x40; ip[7] = 0;                    // keep DF, no fragment offset
    if (ttl > 0) ip[8] = (uint8_t)ttl;
    wr32(tcp + 4, seq);
    fix_checksums(ip);
}

// ---------------------------------------------------------------- packet handlers

// returns true if the packet was consumed (we sent replacements)
static bool handle_tcp_out(HANDLE adapter, INTERMEDIATE_BUFFER& buf, int eth_len)
{
    uint8_t* ip = buf.m_IBuffer + eth_len;
    int ihl = (ip[0] & 0x0f) * 4;
    int total = be16(ip + 2);
    if (total > (int)buf.m_Length - eth_len || total < ihl + 20) return false;
    if (be16(ip + 6) & 0x3fff) return false;                 // IP fragment
    uint8_t* tcp = ip + ihl;
    int thl = (tcp[12] >> 4) * 4;
    int plen = total - ihl - thl;
    if (plen <= 0) return false;
    uint8_t* payload = tcp + thl;
    uint16_t dport = be16(tcp + 2);

    bool target = false;
    std::string sni;
    if (dport == 443 && is_client_hello(payload, plen)) {
        sni = find_sni(payload, plen);
        if (g_cfg.domains.empty()) {
            target = true;                                   // every ClientHello, like GoodbyeDPI
        } else if (!sni.empty()) {
            target = domain_match(sni);                      // SNI visible in the first segment
            if (target) { uint32_t d; memcpy(&d, ip + 16, 4); g_target_ips.insert(d); }
        } else {
            // big (post-quantum) ClientHello: SNI is in a later segment -> decide by server IP
            // learned from DNS answers for the listed domains
            uint32_t d; memcpy(&d, ip + 16, 4);
            target = g_target_ips.count(d) != 0;
        }
    } else if (dport == 80 && g_cfg.http && plen > 4 &&
               (!memcmp(payload, "GET ", 4) || !memcmp(payload, "POST", 4) || !memcmp(payload, "HEAD", 4) ||
                !memcmp(payload, "PUT ", 4) || !memcmp(payload, "OPTI", 4))) {
        target = true;
    }
    if (!target) return false;

    int pos = g_cfg.split_pos;
    if (pos <= 0 || pos >= plen) pos = 0;
    uint32_t seq = be32(tcp + 4);
    uint16_t id = be16(ip + 4);
    uint32_t dst; memcpy(&dst, ip + 16, 4);

    static INTERMEDIATE_BUFFER fake, a, b;

    // fake ClientHello
    if (g_cfg.fake != FAKE_NONE && dport == 443) {
        int ttl = 0; uint32_t fseq = seq;
        bool send = true;
        if (g_cfg.fake == FAKE_TTL) {
            ttl = g_cfg.fake_ttl;
            if (ttl == 0) {
                auto it = g_hops.find(dst);
                ttl = it == g_hops.end() ? 0 : auto_fake_ttl(it->second);
                send = ttl > 0;
            }
        } else {
            fseq = seq - 10000;                                  // outside the receive window
        }
        int flen = (int)g_fake_ch.size();
        if (send && eth_len + ihl + thl + flen <= MAX_ETHER_FRAME) {
            build_segment(buf, eth_len, ihl, thl, g_fake_ch.data(), flen, fseq, ttl, id, fake);
            send_to_adapter(adapter, &fake);
            g_cnt_fake++;
        }
    }

    if (pos == 0) {
        if (g_cfg.fake == FAKE_NONE) return false;
        send_to_adapter(adapter, &buf);                          // original after the fake
        return true;
    }

    build_segment(buf, eth_len, ihl, thl, payload, pos, seq, 0, id, a);
    build_segment(buf, eth_len, ihl, thl, payload + pos, plen - pos, seq + pos, 0, (uint16_t)(id + 1), b);
    a.m_IBuffer[eth_len + ihl + 13] &= ~0x08;                    // no PSH on the first piece
    fix_checksums(a.m_IBuffer + eth_len);
    if (g_cfg.reverse) { send_to_adapter(adapter, &b); send_to_adapter(adapter, &a); }
    else               { send_to_adapter(adapter, &a); send_to_adapter(adapter, &b); }
    g_cnt_split++;
    if (g_cfg.verbose)
        logf("split %s:%u len=%d at %d sni=%s", ip_str(dst).c_str(), dport, plen, pos, sni.empty() ? "?" : sni.c_str());
    return true;
}

static void handle_udp_out(INTERMEDIATE_BUFFER& buf, int eth_len)
{
    uint8_t* ip = buf.m_IBuffer + eth_len;
    int ihl = (ip[0] & 0x0f) * 4;
    uint8_t* udp = ip + ihl;
    if (be16(udp + 2) != 53) return;
    uint32_t dst; memcpy(&dst, ip + 16, 4);
    if (dst == g_cfg.dns_ip) return;
    uint16_t sport = be16(udp);
    g_dns[sport] = { dst, GetTickCount64() };
    memcpy(ip + 16, &g_cfg.dns_ip, 4);
    wr16(udp + 2, g_cfg.dns_port);
    fix_checksums(ip);
    g_cnt_dns_out++;
}

// ---------------------------------------------------------------- encrypted DNS (DoH)
//
// The packet loop owns all state. Worker threads only do the HTTPS request: they take a DohJob from
// g_doh_q->todo and put it back on ->done. A query that has no good answer after DOH_WAIT_MS is sent
// to the plain fallback resolver instead, so DNS keeps working when 1.1.1.1 is not reachable.

#ifndef DOH_HOST                          // a test build can point this at a dead address
#define DOH_HOST L"1.1.1.1"
#endif
static const int DOH_WORKERS = 32, DOH_WAIT_MS = 700, DOH_DOWN_MS = 30000;
static const size_t DOH_MAX_PENDING = 256;

struct DohJob { uint32_t id; std::vector<uint8_t> msg; bool ok; };
struct DohQueue {
    CRITICAL_SECTION cs; HANDLE sem, done_event; HINTERNET session = nullptr, conn = nullptr;
    std::deque<DohJob> todo, done;
};
struct DohPending { HANDLE adapter; INTERMEDIATE_BUFFER buf; int eth_len; ULONGLONG t; };

static DohQueue* g_doh_q = nullptr;       // never freed: workers may outlive run() until the process exits
static std::unordered_map<uint32_t, DohPending> g_doh_pending;
static uint32_t g_doh_next = 1;
static int g_doh_fails = 0;
static ULONGLONG g_doh_last_ok = 0;
static ULONGLONG g_doh_down_until = 0;
static unsigned long long g_cnt_doh = 0, g_cnt_doh_fallback = 0;

static bool doh_request(HINTERNET conn, const std::vector<uint8_t>& q, std::vector<uint8_t>& out)
{
    HINTERNET r = WinHttpOpenRequest(conn, L"POST", L"/dns-query", nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!r) return false;
    DWORD off = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    WinHttpSetOption(r, WINHTTP_OPTION_DISABLE_FEATURE, &off, sizeof off);
    bool ok = false;
    DWORD status = 0, len = sizeof status;
    out.clear();
    if (WinHttpSendRequest(r, L"Content-Type: application/dns-message\r\nAccept: application/dns-message", (DWORD)-1,
                           (void*)q.data(), (DWORD)q.size(), (DWORD)q.size(), 0) &&
        WinHttpReceiveResponse(r, nullptr) &&
        WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr, &status, &len, nullptr) && status == 200) {
        uint8_t b[4096]; DWORD n = 0;
        while ((ok = WinHttpReadData(r, b, sizeof b, &n) != FALSE) && n) {
            if (out.size() + n > 65535) { ok = false; break; }
            out.insert(out.end(), b, b + n);
        }
    }
    WinHttpCloseHandle(r);
    // must be a response to this very query
    return ok && out.size() >= 12 && (out[2] & 0x80) && out[0] == q[0] && out[1] == q[1];
}

static DWORD WINAPI doh_worker(LPVOID p)
{
    auto* d = (DohQueue*)p;
    for (;;) {
        WaitForSingleObject(d->sem, INFINITE);
        DohJob j;
        EnterCriticalSection(&d->cs);
        bool have = !d->todo.empty();
        if (have) { j = std::move(d->todo.front()); d->todo.pop_front(); }
        LeaveCriticalSection(&d->cs);
        if (!have) continue;
        std::vector<uint8_t> out;
        j.ok = doh_request(d->conn, j.msg, out);
        j.msg = std::move(out);
        EnterCriticalSection(&d->cs);
        d->done.push_back(std::move(j));
        LeaveCriticalSection(&d->cs);
        SetEvent(d->done_event);
    }
}

static bool doh_start()
{
    auto* d = new DohQueue;
    InitializeCriticalSection(&d->cs);
    d->sem = CreateSemaphoreW(nullptr, 0, 0x7fffffff, nullptr);
    d->done_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    d->session = WinHttpOpen(L"SafeDPI", WINHTTP_ACCESS_TYPE_NO_PROXY, nullptr, nullptr, 0);
    if (d->session) {
        WinHttpSetTimeouts(d->session, 2000, 2000, 2000, 2000);
        DWORD h2 = WINHTTP_PROTOCOL_FLAG_HTTP2;
        WinHttpSetOption(d->session, WINHTTP_OPTION_ENABLE_HTTP_PROTOCOL, &h2, sizeof h2);
        d->conn = WinHttpConnect(d->session, DOH_HOST, INTERNET_DEFAULT_HTTPS_PORT, 0);   // certificate is valid for the IP
    }
    if (!d->sem || !d->done_event || !d->conn) return false;
    for (int i = 0; i < DOH_WORKERS; i++) {
        HANDLE t = CreateThread(nullptr, 0, doh_worker, d, 0, nullptr);
        if (t) CloseHandle(t); else if (!i) return false;
    }
    g_doh_q = d;
    return true;
}

// queue the DNS query in buf; false = not possible now, use the fallback
static bool doh_submit(HANDLE adapter, const INTERMEDIATE_BUFFER& buf, int eth_len)
{
    if (!g_doh_q || g_doh_pending.size() >= DOH_MAX_PENDING || GetTickCount64() < g_doh_down_until) return false;
    const uint8_t* ip = buf.m_IBuffer + eth_len;
    int ihl = (ip[0] & 0x0f) * 4;
    if (ihl < 20 || (be16(ip + 6) & 0x3fff) || (int)buf.m_Length < eth_len + ihl + 8 + 12) return false;   // fragment / too short
    const uint8_t* udp = ip + ihl;
    int n = be16(udp + 4) - 8;
    if (be16(udp + 2) != 53 || n < 12 || eth_len + ihl + 8 + n > (int)buf.m_Length || (udp[8 + 2] & 0x80)) return false;
    DohJob j{ g_doh_next++, std::vector<uint8_t>(udp + 8, udp + 8 + n), false };
    g_doh_pending[j.id] = { adapter, buf, eth_len, GetTickCount64() };
    EnterCriticalSection(&g_doh_q->cs);
    g_doh_q->todo.push_back(std::move(j));
    LeaveCriticalSection(&g_doh_q->cs);
    ReleaseSemaphore(g_doh_q->sem, 1, nullptr);
    return true;
}

static void doh_fallback(DohPending& p)
{
    // a single slow name is not an outage: count it only if nothing else was answered since it was sent
    if (g_doh_last_ok < p.t && g_doh_fails < 3 && ++g_doh_fails == 3) logf("encrypted DNS (1.1.1.1) not working, using %s:%u", ip_str(g_cfg.dns_ip).c_str(), g_cfg.dns_port);
    if (g_doh_fails >= 3) g_doh_down_until = GetTickCount64() + DOH_DOWN_MS;   // then one query tries again
    handle_udp_out(p.buf, p.eth_len);
    send_to_adapter(p.adapter, &p.buf);
    g_cnt_doh_fallback++;
}

// largest UDP answer the client accepts (EDNS size if it sent one), limited to one normal packet
static int dns_udp_limit(const uint8_t* m, int len)
{
    int lim = 512;
    if (be16(m + 4) == 1 && !be16(m + 6) && !be16(m + 8) && be16(m + 10)) {
        int off = dns_name(m, len, 12, nullptr);
        if (off > 0 && off + 4 + 11 <= len && m[off + 4] == 0 && be16(m + off + 5) == 41) lim = std::max(lim, (int)be16(m + off + 7));
    }
    return std::min(lim, 1472);
}

// cut an answer down to the records that fit and set the TC bit
static void dns_truncate(std::vector<uint8_t>& m, int lim)
{
    int len = (int)m.size(), off = 12, an = 0, total = be16(&m[6]);
    for (int i = 0; i < be16(&m[4]); i++) { off = dns_name(m.data(), len, off, nullptr); if (off < 0 || (off += 4) > len) { off = 12; wr16(&m[4], 0); total = 0; break; } }
    int keep = off;
    for (; an < total; an++) {
        off = dns_name(m.data(), len, off, nullptr);
        if (off < 0 || off + 10 > len) break;
        off += 10 + be16(&m[off + 8]);
        if (off > len || off > lim) break;
        keep = off;
    }
    if (an < total || !total) m[2] |= 0x02;
    wr16(&m[6], (uint16_t)an); wr16(&m[8], 0); wr16(&m[10], 0);
    m.resize(keep);
}

// turn the saved query packet into the answer packet and hand it to Windows
static void doh_answer(DohPending& p, std::vector<uint8_t>& m)
{
    uint8_t* eth = p.buf.m_IBuffer;
    uint8_t* ip = eth + p.eth_len;
    uint8_t* udp = ip + (ip[0] & 0x0f) * 4;
    int lim = dns_udp_limit(udp + 8, be16(udp + 4) - 8);
    if (!g_cfg.domains.empty()) learn_dns_answer(m.data(), (int)m.size());
    if ((int)m.size() > lim) dns_truncate(m, lim);
    uint16_t sport = be16(udp);
    uint8_t mac[6], addr[4];
    memcpy(mac, eth, 6); memcpy(eth, eth + 6, 6); memcpy(eth + 6, mac, 6);
    memcpy(addr, ip + 12, 4); memcpy(ip + 12, ip + 16, 4); memcpy(ip + 16, addr, 4);
    udp = ip + 20;                                           // no IP options in the answer
    ip[0] = 0x45; ip[1] = 0;
    wr16(ip + 2, (uint16_t)(28 + m.size()));
    wr16(ip + 4, (uint16_t)rand()); wr16(ip + 6, 0);
    ip[8] = 64; ip[9] = IPPROTO_UDP;
    wr16(udp, 53); wr16(udp + 2, sport); wr16(udp + 4, (uint16_t)(8 + m.size()));
    memcpy(udp + 8, m.data(), m.size());
    p.buf.m_Length = (DWORD)(p.eth_len + 28 + m.size());
    p.buf.m_dwDeviceFlags = PACKET_FLAG_ON_RECEIVE;
    fix_checksums(ip);
    ETH_REQUEST req{};
    req.hAdapterHandle = p.adapter;
    req.EthPacket.Buffer = &p.buf;
    g_api->SendPacketToMstcp(&req);
    g_cnt_doh++;
}

// finished requests and timeouts; called from the packet loop
static void doh_poll()
{
    if (!g_doh_q) return;
    std::deque<DohJob> done;
    EnterCriticalSection(&g_doh_q->cs);
    done.swap(g_doh_q->done);
    LeaveCriticalSection(&g_doh_q->cs);
    for (auto& j : done) {
        auto it = g_doh_pending.find(j.id);
        if (j.ok) g_doh_last_ok = GetTickCount64();
        if (it == g_doh_pending.end()) continue;             // already answered by the fallback
        if (j.ok) {
            if (g_doh_fails >= 3) logf("encrypted DNS (1.1.1.1) works again");
            g_doh_fails = 0; g_doh_down_until = 0;
            doh_answer(it->second, j.msg);
        } else doh_fallback(it->second);
        g_doh_pending.erase(it);
    }
    ULONGLONG now = GetTickCount64();
    for (auto it = g_doh_pending.begin(); it != g_doh_pending.end();)
        if (now - it->second.t > DOH_WAIT_MS) { doh_fallback(it->second); it = g_doh_pending.erase(it); } else ++it;
}

static void handle_udp_in(INTERMEDIATE_BUFFER& buf, int eth_len)
{
    uint8_t* ip = buf.m_IBuffer + eth_len;
    int ihl = (ip[0] & 0x0f) * 4;
    uint8_t* udp = ip + ihl;
    uint32_t src; memcpy(&src, ip + 12, 4);
    if (src != g_cfg.dns_ip || be16(udp) != g_cfg.dns_port) return;
    auto it = g_dns.find(be16(udp + 2));
    if (it == g_dns.end()) return;
    if (!g_cfg.domains.empty()) {
        int ulen = be16(udp + 4);
        int avail = (int)buf.m_Length - eth_len - ihl;
        if (ulen > 8 && ulen <= avail) learn_dns_answer(udp + 8, ulen - 8);
    }
    memcpy(ip + 12, &it->second.orig_dst, 4);
    wr16(udp, 53);
    fix_checksums(ip);
    g_cnt_dns_in++;
}

static void handle_tcp_in(INTERMEDIATE_BUFFER& buf, int eth_len)
{
    uint8_t* ip = buf.m_IBuffer + eth_len;
    int ihl = (ip[0] & 0x0f) * 4;
    uint8_t* tcp = ip + ihl;
    if ((tcp[13] & 0x12) != 0x12) { g_non_synack_seen++; return; }
    uint8_t ttl = ip[8];
    uint8_t init = ttl <= 64 ? 64 : (ttl <= 128 ? 128 : 255);
    uint32_t src; memcpy(&src, ip + 12, 4);
    g_hops[src] = (uint8_t)(init - ttl);
}

// ---------------------------------------------------------------- filters

static void add_filter(std::vector<STATIC_FILTER>& v, DWORD dir, uint8_t proto, int sport, int dport, uint32_t ip_src_net, uint8_t tcp_flags, DWORD action)
{
    STATIC_FILTER f{};
    f.m_Adapter.QuadPart = 0;
    f.m_dwDirectionFlags = dir;
    f.m_FilterAction = action;
    f.m_ValidFields = NETWORK_LAYER_VALID | TRANSPORT_LAYER_VALID;
    f.m_NetworkFilter.m_dwUnionSelector = IPV4;
    f.m_NetworkFilter.m_IPv4.m_ValidFields = IP_V4_FILTER_PROTOCOL;
    f.m_NetworkFilter.m_IPv4.m_Protocol = proto;
    if (ip_src_net) {
        f.m_NetworkFilter.m_IPv4.m_ValidFields |= IP_V4_FILTER_SRC_ADDRESS;
        f.m_NetworkFilter.m_IPv4.m_SrcAddress.m_AddressType = IP_SUBNET_V4_TYPE;
        f.m_NetworkFilter.m_IPv4.m_SrcAddress.m_IpSubnet.m_Ip = ip_src_net;
        f.m_NetworkFilter.m_IPv4.m_SrcAddress.m_IpSubnet.m_IpMask = 0xffffffff;
    }
    f.m_TransportFilter.m_dwUnionSelector = TCPUDP;
    auto& t = f.m_TransportFilter.m_TcpUdp;
    if (sport >= 0) { t.m_ValidFields |= TCPUDP_SRC_PORT; t.m_SourcePort.m_StartRange = t.m_SourcePort.m_EndRange = (unsigned short)sport; }
    if (dport >= 0) { t.m_ValidFields |= TCPUDP_DEST_PORT; t.m_DestPort.m_StartRange = t.m_DestPort.m_EndRange = (unsigned short)dport; }
    if (tcp_flags)  { t.m_ValidFields |= TCPUDP_TCP_FLAGS; t.m_TCPFlags = tcp_flags; }
    v.push_back(f);
}

static bool apply_filters(bool with_synack)
{
    std::vector<STATIC_FILTER> v;
    add_filter(v, PACKET_FLAG_ON_SEND, IPPROTO_TCP, -1, 443, 0, 0, FILTER_PACKET_REDIRECT);
    if (g_cfg.http) add_filter(v, PACKET_FLAG_ON_SEND, IPPROTO_TCP, -1, 80, 0, 0, FILTER_PACKET_REDIRECT);
    if (g_cfg.dns) {
        add_filter(v, PACKET_FLAG_ON_SEND, IPPROTO_UDP, -1, 53, 0, 0, FILTER_PACKET_REDIRECT);
        add_filter(v, PACKET_FLAG_ON_RECEIVE, IPPROTO_UDP, g_cfg.dns_port, -1, g_cfg.dns_ip, 0, FILTER_PACKET_REDIRECT);
    }
    if (with_synack) add_filter(v, PACKET_FLAG_ON_RECEIVE, IPPROTO_TCP, 443, -1, 0, 0x12, FILTER_PACKET_REDIRECT);
    STATIC_FILTER pass{};
    pass.m_dwDirectionFlags = PACKET_FLAG_ON_SEND | PACKET_FLAG_ON_RECEIVE;
    pass.m_FilterAction = FILTER_PACKET_PASS;
    v.push_back(pass);

    size_t sz = sizeof(STATIC_FILTER_TABLE) + sizeof(STATIC_FILTER) * (v.size() - 1);
    std::vector<uint8_t> mem(sz);
    auto* table = (PSTATIC_FILTER_TABLE)mem.data();
    table->m_TableSize = (DWORD)v.size();
    memcpy(table->m_StaticFilters, v.data(), sizeof(STATIC_FILTER) * v.size());
    g_synack_filter = with_synack;
    return g_api->SetPacketFilterTable(table) != FALSE;
}

// ---------------------------------------------------------------- main loop

static void release_adapters()
{
    if (!g_api) return;
    for (size_t i = 0; i < g_adapter_handles.size(); i++) {
        ADAPTER_MODE m{}; m.hAdapterHandle = g_adapter_handles[i]; m.dwFlags = 0;
        g_api->SetPacketEvent(g_adapter_handles[i], nullptr);
        g_api->SetAdapterMode(&m);
        g_api->FlushAdapterPacketQueue(g_adapter_handles[i]);
        CloseHandle(g_events[i]);
    }
    g_api->ResetPacketFilterTable();
    g_adapter_handles.clear(); g_events.clear();
}

// Forget answers Windows cached before we were running, otherwise a fake address from the provider
// keeps being used until it expires. Needs admin rights (the service has them).
static void flush_dns_cache()
{
    HMODULE h = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    auto f = h ? (BOOL(WINAPI*)())GetProcAddress(h, "DnsFlushResolverCache") : nullptr;
    if (!f || !f()) logf("note: could not clear the Windows DNS cache");
}

static int run()
{
    build_fake_client_hello();
    g_api = new CNdisApi();
    if (!g_api->IsDriverLoaded()) { logf("ERROR: WinpkFilter driver (ndisrd) is not loaded"); return 2; }

    if (!g_api->GetTcpipBoundAdaptersInfo(&g_adapters)) { logf("ERROR: cannot list adapters"); return 3; }

    if (!apply_filters(g_cfg.fake == FAKE_TTL && g_cfg.fake_ttl == 0)) { logf("ERROR: SetPacketFilterTable failed"); return 4; }

    for (unsigned i = 0; i < g_adapters.m_nAdapterCount && g_events.size() < MAXIMUM_WAIT_OBJECTS - 2; i++) {
        HANDLE h = g_adapters.m_nAdapterHandle[i];
        HANDLE ev = CreateEvent(nullptr, TRUE, FALSE, nullptr);
        if (!ev || !g_api->SetPacketEvent(h, ev)) { if (ev) CloseHandle(ev); continue; }
        ADAPTER_MODE m{}; m.hAdapterHandle = h; m.dwFlags = MSTCP_FLAG_SENT_TUNNEL | MSTCP_FLAG_RECV_TUNNEL;
        g_api->SetAdapterMode(&m);
        g_adapter_handles.push_back(h);
        g_events.push_back(ev);
        char name[ADAPTER_NAME_SIZE + 1] = {};
        CNdisApi::ConvertWindows2000AdapterName((const char*)g_adapters.m_szAdapterNameList[i], name, ADAPTER_NAME_SIZE);
        logf("attached: %s", name);
    }
    if (g_events.empty()) { logf("ERROR: no adapter attached"); return 5; }

    if (g_cfg.dns && g_cfg.doh && !doh_start()) { logf("WARNING: encrypted DNS could not start (%lu), using the fallback", GetLastError()); g_cfg.doh = false; }

    logf("running: split=%d reverse=%d fake=%s fake_ttl=%d http=%d dns=%s%s:%u domains=%zu",
         g_cfg.split_pos, g_cfg.reverse, g_cfg.fake == FAKE_NONE ? "none" : g_cfg.fake == FAKE_TTL ? "ttl" : "badseq",
         g_cfg.fake_ttl, g_cfg.http, g_cfg.dns && g_cfg.doh ? "https://1.1.1.1, fallback " : "", g_cfg.dns ? ip_str(g_cfg.dns_ip).c_str() : "off", g_cfg.dns_port, g_cfg.domains.size());

    if (g_cfg.dns) flush_dns_cache();

    std::vector<HANDLE> waits = g_events;
    waits.push_back(g_stop);
    const DWORD stop_index = (DWORD)waits.size() - 1;
    if (g_doh_q) waits.push_back(g_doh_q->done_event);
    static INTERMEDIATE_BUFFER buf;
    ETH_REQUEST req{};
    req.EthPacket.Buffer = &buf;
    ULONGLONG last_stats = GetTickCount64(), last_gc = last_stats;

    for (;;) {
        DWORD w = WaitForMultipleObjects((DWORD)waits.size(), waits.data(), FALSE, g_doh_pending.empty() ? 5000 : 50);
        if (w == WAIT_OBJECT_0 + stop_index) break;
        if (w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + g_events.size()) {
            size_t i = w - WAIT_OBJECT_0;
            HANDLE adapter = g_adapter_handles[i];
            req.hAdapterHandle = adapter;
            while (g_api->ReadPacket(&req)) {
                int eth_len = 14;
                bool consumed = false;
                if (buf.m_Length > 34 && be16(buf.m_IBuffer + 12) == 0x0800) {
                    uint8_t* ip = buf.m_IBuffer + eth_len;
                    uint8_t proto = ip[9];
                    if (buf.m_dwDeviceFlags == PACKET_FLAG_ON_SEND) {
                        if (proto == IPPROTO_TCP) consumed = handle_tcp_out(adapter, buf, eth_len);
                        else if (proto == IPPROTO_UDP && g_cfg.dns) {
                            consumed = g_cfg.doh && doh_submit(adapter, buf, eth_len);
                            if (!consumed) handle_udp_out(buf, eth_len);
                        }
                    } else {
                        if (proto == IPPROTO_UDP && g_cfg.dns) handle_udp_in(buf, eth_len);
                        else if (proto == IPPROTO_TCP) handle_tcp_in(buf, eth_len);
                    }
                }
                if (consumed) continue;
                if (buf.m_dwDeviceFlags == PACKET_FLAG_ON_SEND) g_api->SendPacketToAdapter(&req);
                else g_api->SendPacketToMstcp(&req);
            }
            ResetEvent(g_events[i]);
        }
        doh_poll();
        ULONGLONG now = GetTickCount64();
        if (g_synack_filter && g_non_synack_seen > 50) {
            logf("WARNING: driver TCP-flags filter matches non SYN/ACK packets; disabling auto-ttl tracking");
            apply_filters(false);
            g_non_synack_seen = 0;
        }
        if (now - last_gc > 30000) {
            for (auto it = g_dns.begin(); it != g_dns.end();) it = (now - it->second.t > 30000) ? g_dns.erase(it) : std::next(it);
            if (g_hops.size() > 20000) g_hops.clear();
            last_gc = now;
        }
        if (now - last_stats > 600000) {
            logf("stats: split=%llu fake=%llu doh=%llu doh_fallback=%llu dns_out=%llu dns_in=%llu", g_cnt_split, g_cnt_fake, g_cnt_doh, g_cnt_doh_fallback, g_cnt_dns_out, g_cnt_dns_in);
            last_stats = now;
        }
    }
    logf("stopping: split=%llu fake=%llu doh=%llu doh_fallback=%llu dns_out=%llu dns_in=%llu", g_cnt_split, g_cnt_fake, g_cnt_doh, g_cnt_doh_fallback, g_cnt_dns_out, g_cnt_dns_in);
    release_adapters();
    return 0;
}

// ---------------------------------------------------------------- args

static bool parse_args(int argc, char** argv, std::string* passthrough)
{
    inet_pton(AF_INET, "77.88.8.8", &g_cfg.dns_ip);
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](void) -> std::string { if (i + 1 >= argc) { fprintf(stderr, "missing value for %s\n", a.c_str()); exit(1); } return argv[++i]; };
        bool keep = true;
        if (a == "--install" || a == "--uninstall" || a == "--service") { keep = false; }
        else if (a == "--split") g_cfg.split_pos = atoi(next().c_str());
        else if (a == "--no-reverse") g_cfg.reverse = false;
        else if (a == "--fake") { std::string m = next(); g_cfg.fake = m == "ttl" ? FAKE_TTL : m == "badseq" ? FAKE_BADSEQ : FAKE_NONE; }
        else if (a == "--fake-ttl") g_cfg.fake_ttl = atoi(next().c_str());
        else if (a == "--http") g_cfg.http = true;
        else if (a == "--no-dns") g_cfg.dns = false;
        else if (a == "--dns") {
            g_cfg.doh = false;
            std::string v = next(); size_t c = v.find(':');
            std::string host = v.substr(0, c);
            if (inet_pton(AF_INET, host.c_str(), &g_cfg.dns_ip) != 1) { fprintf(stderr, "bad --dns\n"); return false; }
            g_cfg.dns_port = c == std::string::npos ? 53 : (uint16_t)atoi(v.c_str() + c + 1);
        }
        else if (a == "--domains") {
            std::string v = next(); size_t s = 0;
            while (s <= v.size()) { size_t e = v.find(',', s); if (e == std::string::npos) e = v.size();
                std::string d = v.substr(s, e - s); std::transform(d.begin(), d.end(), d.begin(), ::tolower);
                if (!d.empty()) g_cfg.domains.push_back(d); s = e + 1; }
        }
        else if (a == "--log") g_cfg.log_file = next();
        else if (a == "-v") g_cfg.verbose = true;
        else { fprintf(stderr, "unknown option %s\n", a.c_str()); return false; }
        if (keep && passthrough) {
            // re-quote this option and its value for the service command line
            *passthrough += " " + a;
            if (a == "--split" || a == "--fake" || a == "--fake-ttl" || a == "--dns" || a == "--domains" || a == "--log")
                *passthrough += " \"" + std::string(argv[i]) + "\"";
        }
    }
    return true;
}

// ---------------------------------------------------------------- tray settings

// %ProgramData%\SafeDPI\config.ini is written by the tray icon without admin rights, so it is untrusted:
// only these fixed choices are accepted (no free DNS address, file path or domain). Missing or unknown
// values keep what the service command line says. Read by the service only, at every start.
static void load_tray_settings()
{
    char dir[MAX_PATH];
    DWORD n = GetEnvironmentVariableA("ProgramData", dir, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    std::string file = std::string(dir) + "\\SafeDPI\\config.ini";
    auto get = [&](const char* key) -> std::string {
        char v[32]; GetPrivateProfileStringA("SafeDPI", key, "", v, sizeof v, file.c_str()); return v;
    };
    auto flag = [&](const char* key, bool& out) { std::string v = get(key); if (v == "1") out = true; else if (v == "0") out = false; };

    if (get("scope") == "all") g_cfg.domains.clear();
    std::string v = get("dns");
    if (v == "off") g_cfg.dns = false;
    else if (v == "cloudflare") g_cfg.dns = g_cfg.doh = true;
    else if (v == "yandex")  { g_cfg.dns = true; g_cfg.doh = false; inet_pton(AF_INET, "77.88.8.8", &g_cfg.dns_ip); g_cfg.dns_port = 1253; }
    else if (v == "opendns") { g_cfg.dns = true; g_cfg.doh = false; inet_pton(AF_INET, "208.67.222.222", &g_cfg.dns_ip); g_cfg.dns_port = 443; }
    v = get("split");
    if (v == "1" || v == "2" || v == "3" || v == "5") g_cfg.split_pos = atoi(v.c_str());
    v = get("fake");
    if (v == "none") g_cfg.fake = FAKE_NONE;
    else if (v == "ttl") g_cfg.fake = FAKE_TTL;
    else if (v == "badseq") g_cfg.fake = FAKE_BADSEQ;
    flag("reverse", g_cfg.reverse);
    flag("http", g_cfg.http);
    flag("verbose", g_cfg.verbose);
}

// ---------------------------------------------------------------- service

static const wchar_t* SVC_NAME = L"SafeDPI";
// default service DACL + SERVICE_START/STOP (RP/WP) for interactive users (IU)
static const wchar_t* SERVICE_SDDL =
    L"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
static SERVICE_STATUS_HANDLE g_ssh;
static SERVICE_STATUS g_ss;

static void set_status(DWORD state, DWORD exit_code = 0)
{
    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = state;
    g_ss.dwControlsAccepted = state == SERVICE_RUNNING ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN) : 0;
    g_ss.dwWin32ExitCode = exit_code ? ERROR_SERVICE_SPECIFIC_ERROR : 0;
    g_ss.dwServiceSpecificExitCode = exit_code;
    g_ss.dwWaitHint = 3000;
    SetServiceStatus(g_ssh, &g_ss);
}

static DWORD WINAPI svc_ctrl(DWORD ctrl, DWORD, LPVOID, LPVOID)
{
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) { set_status(SERVICE_STOP_PENDING); SetEvent(g_stop); }
    return NO_ERROR;
}

static void WINAPI svc_main(DWORD, LPWSTR*)
{
    g_ssh = RegisterServiceCtrlHandlerExW(SVC_NAME, svc_ctrl, nullptr);
    set_status(SERVICE_START_PENDING);
    set_status(SERVICE_RUNNING);
    int rc = run();
    set_status(SERVICE_STOPPED, rc);
}

static int install_service(const std::string& args)
{
    char exe[MAX_PATH]; GetModuleFileNameA(nullptr, exe, MAX_PATH);
    std::string cmd = std::string("\"") + exe + "\" --service" + args;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { printf("OpenSCManager failed %lu (run as administrator)\n", GetLastError()); return 1; }
    SC_HANDLE s = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
    if (s) {
        SERVICE_STATUS st; ControlService(s, SERVICE_CONTROL_STOP, &st); Sleep(1500);
        ChangeServiceConfigA(s, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, cmd.c_str(), nullptr, nullptr, "ndisrd\0\0", nullptr, nullptr, "SafeDPI");
    } else {
        s = CreateServiceA(scm, "SafeDPI", "SafeDPI", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                           SERVICE_ERROR_NORMAL, cmd.c_str(), nullptr, nullptr, "ndisrd\0\0", nullptr, nullptr);
        if (!s) { printf("CreateService failed %lu\n", GetLastError()); CloseServiceHandle(scm); return 1; }
    }
    // let interactive users start/stop it (tray icon) without UAC; rest = Windows defaults
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(SERVICE_SDDL, SDDL_REVISION_1, &sd, nullptr)) {
        SetServiceObjectSecurity(s, DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
    }
    SERVICE_DESCRIPTIONA d{ (LPSTR)"DPI bypass (GoodbyeDPI style) on the WinpkFilter driver; works together with PS Remote Play 9.x" };
    ChangeServiceConfig2A(s, SERVICE_CONFIG_DESCRIPTION, &d);
    BOOL ok = StartServiceA(s, 0, nullptr);
    printf("service installed: %s\nstart: %s (%lu)\n", cmd.c_str(), ok ? "ok" : "failed", ok ? 0 : GetLastError());
    CloseServiceHandle(s); CloseServiceHandle(scm);
    return ok ? 0 : 1;
}

static int uninstall_service()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { printf("OpenSCManager failed %lu\n", GetLastError()); return 1; }
    SC_HANDLE s = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
    if (!s) { printf("service not installed\n"); CloseServiceHandle(scm); return 0; }
    SERVICE_STATUS st; ControlService(s, SERVICE_CONTROL_STOP, &st); Sleep(1500);
    BOOL ok = DeleteService(s);
    printf("service removed: %s\n", ok ? "ok" : "failed");
    CloseServiceHandle(s); CloseServiceHandle(scm);
    return ok ? 0 : 1;
}

static BOOL WINAPI on_ctrl_c(DWORD) { SetEvent(g_stop); return TRUE; }

static const wchar_t* STOP_EVENT_NAME = L"Global\\SafeDPI_Stop";

int main(int argc, char** argv)
{
    InitializeCriticalSection(&g_log_cs);
    srand((unsigned)GetTickCount64());
    bool install = false, uninstall = false, service = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--install")) install = true;
        if (!strcmp(argv[i], "--uninstall")) uninstall = true;
        if (!strcmp(argv[i], "--service")) service = true;
    }
    if (uninstall) return uninstall_service();
    for (int i = 1; i < argc; i++) if (!strcmp(argv[i], "--stop")) {
        HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, STOP_EVENT_NAME);
        if (!e) { printf("no running console instance\n"); return 1; }
        SetEvent(e); CloseHandle(e); printf("stop signalled\n"); return 0;
    }
    std::string passthrough;
    if (!parse_args(argc, argv, &passthrough)) return 1;
    if (install) return install_service(passthrough);

    if (!g_cfg.log_file.empty()) g_log = _fsopen(g_cfg.log_file.c_str(), "a", _SH_DENYWR);
    // named so that "safedpi.exe --stop" (or a script) can end a console instance cleanly
    g_stop = CreateEventW(nullptr, TRUE, FALSE, STOP_EVENT_NAME);
    if (!g_stop) g_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    else if (GetLastError() == ERROR_ALREADY_EXISTS && !service) { ResetEvent(g_stop); }

    if (service) {
        g_service = true;
        load_tray_settings();
        SERVICE_TABLE_ENTRYW t[] = { { (LPWSTR)SVC_NAME, svc_main }, { nullptr, nullptr } };
        StartServiceCtrlDispatcherW(t);
        return 0;
    }
    SetConsoleCtrlHandler(on_ctrl_c, TRUE);
    return run();
}
