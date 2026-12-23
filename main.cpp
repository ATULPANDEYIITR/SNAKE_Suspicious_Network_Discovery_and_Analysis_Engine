#include <algorithm>
#include <atomic>
#include <chrono>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "Ws2_32.lib")
using sock_t = SOCKET;
static constexpr sock_t BAD_SOCKET = INVALID_SOCKET;
static void close_sock(sock_t s) { closesocket(s); }
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using sock_t = int;
static constexpr sock_t BAD_SOCKET = -1;
static void close_sock(sock_t s) { close(s); }
#endif

namespace {
constexpr unsigned MAX_HOSTS = 1024, MAX_PORTS = 256, MAX_WORKERS = 64, MAX_TIMEOUT = 5000;
constexpr std::uint64_t MAX_PROBES = 32768;
constexpr const char* VERSION = "0.1.1";
const std::string DEFAULT_PORTS = "21,22,23,25,53,80,110,139,143,443,445,993,995,1433,3306,3389,5432,5900,6379,8080,8443,9200,11211,27017";
struct Config { std::string target, report; std::set<unsigned> ports; unsigned timeout=300, workers=32; };
struct Host { std::uint32_t ip=0; std::vector<unsigned> open; };

unsigned number(const std::string& s, const std::string& name) {
    unsigned value = 0;
    const auto result = std::from_chars(s.data(), s.data() + s.size(), value, 10);
    if (s.empty() || result.ec != std::errc{} || result.ptr != s.data() + s.size() || value > 65535) {
        throw std::runtime_error("Invalid " + name + ": " + s);
    }
    return value;
}
bool allowed(std::uint32_t ip) {
    return (ip&0xff000000U)==0x0a000000U || (ip&0xfff00000U)==0xac100000U ||
           (ip&0xffff0000U)==0xc0a80000U || (ip&0xff000000U)==0x7f000000U;
}
std::string ipText(std::uint32_t ip) {
    in_addr a{}; a.s_addr=htonl(ip); char b[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET,&a,b,sizeof(b))) throw std::runtime_error("Cannot format IPv4 address");
    return b;
}
std::vector<std::uint32_t> targets(const std::string& cidr) {
    auto slash=cidr.find('/');
    if (slash==std::string::npos) throw std::runtime_error("Use an IPv4 CIDR target, such as 192.168.1.0/24 or 127.0.0.1/32");
    in_addr a{}; auto text=cidr.substr(0,slash);
    if (inet_pton(AF_INET,text.c_str(),&a)!=1) throw std::runtime_error("Invalid IPv4 target");
    unsigned prefix=number(cidr.substr(slash+1),"CIDR prefix");
    if(prefix>32) throw std::runtime_error("CIDR prefix must be 0-32");
    auto ip=ntohl(a.s_addr); std::uint32_t mask=prefix==0?0U:(0xffffffffU<<(32-prefix));
    std::uint32_t net=ip&mask; std::uint64_t total=1ULL<<(32-prefix), count=prefix<=30?total-2:total;
    if(count==0 || count>MAX_HOSTS) throw std::runtime_error("Target has too many usable addresses; maximum is 1,024");
    std::uint64_t first=static_cast<std::uint64_t>(net)+(prefix<=30?1:0);
    std::uint64_t last=static_cast<std::uint64_t>(net)+total-(prefix<=30?2:1);
    std::vector<std::uint32_t> out; out.reserve(static_cast<std::size_t>(count));
    for(auto x=first;x<=last;++x) {
        auto v=static_cast<std::uint32_t>(x);
        if(!allowed(v)) throw std::runtime_error("Target is outside the allowed RFC1918/loopback scope: "+ipText(v));
        out.push_back(v);
    }
    return out;
}
std::set<unsigned> ports(const std::string& s) {
    std::set<unsigned> out;
    if (s.empty()) throw std::runtime_error("At least one TCP port is required");

    std::size_t start = 0;
    while (start < s.size()) {
        const std::size_t comma = s.find(',', start);
        const std::size_t end = comma == std::string::npos ? s.size() : comma;
        const std::string part = s.substr(start, end - start);
        if (part.empty()) throw std::runtime_error("Port list contains an empty item");

        const std::size_t dash = part.find('-');
        if (dash == std::string::npos) {
            const unsigned port = number(part, "TCP port");
            if (port == 0) throw std::runtime_error("TCP ports must be 1-65535");
            out.insert(port);
        } else {
            if (part.find('-', dash + 1) != std::string::npos) {
                throw std::runtime_error("Invalid TCP port range: " + part);
            }
            const unsigned first = number(part.substr(0, dash), "range start");
            const unsigned last = number(part.substr(dash + 1), "range end");
            if (first == 0 || first > last || last - first >= MAX_PORTS) {
                throw std::runtime_error("Invalid or excessive TCP port range: " + part);
            }
            for (unsigned port = first; port <= last; ++port) out.insert(port);
        }
        if (out.size() > MAX_PORTS) throw std::runtime_error("Maximum 256 unique ports");
        if (comma == std::string::npos) break;
        start = comma + 1;
        if (start == s.size()) throw std::runtime_error("Port list contains an empty item");
    }

    if (out.empty()) throw std::runtime_error("At least one TCP port is required");
    return out;
}

std::string service(unsigned p) {
    switch(p) {
        case 21:return "ftp"; case 22:return "ssh"; case 23:return "telnet"; case 25:return "smtp";
        case 53:return "dns"; case 80:return "http"; case 139:return "netbios-ssn"; case 443:return "https";
        case 445:return "smb"; case 1433:return "mssql"; case 3306:return "mysql"; case 3389:return "rdp";
        case 5432:return "postgresql"; case 5900:return "vnc"; case 6379:return "redis";
        case 9200:return "elasticsearch"; case 11211:return "memcached"; case 27017:return "mongodb";
        default:return "unknown";
    }
}
std::string level(unsigned p) {
    if(p==23||p==445||p==3389||p==5900||p==6379||p==9200||p==11211||p==27017) return "high";
    if(p==21||p==25||p==139||p==1433||p==3306||p==5432) return "medium";
    return "info";
}
bool openTcp(std::uint32_t ip,unsigned port,unsigned ms) {
    sock_t s=::socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if(s==BAD_SOCKET) return false;
#ifdef _WIN32
    u_long mode=1;
    if(ioctlsocket(s,FIONBIO,&mode)!=0) {close_sock(s);return false;}
#else
    int flags=fcntl(s,F_GETFL,0);
    if(flags<0||fcntl(s,F_SETFL,flags|O_NONBLOCK)<0) {close_sock(s);return false;}
#endif
    sockaddr_in addr{}; addr.sin_family=AF_INET; addr.sin_port=htons(static_cast<unsigned short>(port)); addr.sin_addr.s_addr=htonl(ip);
    int rc=::connect(s,reinterpret_cast<sockaddr*>(&addr),sizeof(addr));
    if(rc==0){close_sock(s);return true;}
#ifdef _WIN32
    int e=WSAGetLastError();
    if(e!=WSAEWOULDBLOCK&&e!=WSAEINPROGRESS&&e!=WSAEALREADY){close_sock(s);return false;}
#else
    if(errno!=EINPROGRESS&&errno!=EWOULDBLOCK&&errno!=EALREADY){close_sock(s);return false;}
#endif
    fd_set w; FD_ZERO(&w); FD_SET(s,&w); timeval t{}; t.tv_sec=ms/1000; t.tv_usec=(ms%1000)*1000;
#ifdef _WIN32
    rc=select(0,nullptr,&w,nullptr,&t);
#else
    rc=select(s+1,nullptr,&w,nullptr,&t);
#endif
    if(rc<=0){close_sock(s);return false;}
    int error=0;
#ifdef _WIN32
    int len=sizeof(error); rc=getsockopt(s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&error),&len);
#else
    socklen_t len=sizeof(error); rc=getsockopt(s,SOL_SOCKET,SO_ERROR,&error,&len);
#endif
    close_sock(s); return rc==0&&error==0;
}
std::string timestamp() {
    std::time_t now=std::time(nullptr); std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm,&now);
#else
    gmtime_r(&now,&tm);
#endif
    std::ostringstream s; s<<std::put_time(&tm,"%Y-%m-%dT%H:%M:%SZ"); return s.str();
}
std::optional<std::string> environment(const char* name) {
#if defined(_MSC_VER)
    char* buffer = nullptr;
    std::size_t length = 0;
    if (_dupenv_s(&buffer, &length, name) != 0 || buffer == nullptr) {
        std::free(buffer);
        return std::nullopt;
    }
    std::string value(buffer);
    std::free(buffer);
    return value;
#else
    const char* value = std::getenv(name);
    if (value == nullptr) return std::nullopt;
    return std::string(value);
#endif
}

Config parse(int argc,char** argv) {
    Config config;
    bool ports_from_cli = false;
    bool timeout_from_cli = false;
    bool workers_from_cli = false;

    for (int i = 1; i < argc; ++i) {
        const std::string argument = argv[i];
        if (argument == "--help" || argument == "-h") {
            std::cout << "SNAKE " << VERSION
                      << "\n--target IPv4/CIDR [--ports 22,80,443 or 8000-8010]"
                      << " [--timeout-ms 300] [--workers 32] [--json FILE]"
                      << "\nPrivate RFC1918 and loopback ranges only. TCP attempts may be logged.\n";
            std::exit(0);
        }
        if (argument == "--version") {
            std::cout << VERSION << "\n";
            std::exit(0);
        }
        const bool takes_value = argument == "--target" || argument == "--ports" ||
                                 argument == "--timeout-ms" || argument == "--workers" ||
                                 argument == "--json";
        if (!takes_value) throw std::runtime_error("Unknown option: " + argument);
        if (i + 1 >= argc) throw std::runtime_error("Missing value for " + argument);
        const std::string value = argv[++i];

        if (argument == "--target") {
            config.target = value;
        } else if (argument == "--ports") {
            config.ports = ports(value);
            ports_from_cli = true;
        } else if (argument == "--timeout-ms") {
            config.timeout = number(value, "timeout");
            timeout_from_cli = true;
        } else if (argument == "--workers") {
            config.workers = number(value, "workers");
            workers_from_cli = true;
        } else if (argument == "--json") {
            if (value.empty()) throw std::runtime_error("--json requires a non-empty file path");
            config.report = value;
        }
    }

    if (config.target.empty()) throw std::runtime_error("--target is required; use --help");

    if (!ports_from_cli) {
        const auto environment_ports = environment("SNAKE_DEFAULT_PORTS");
        config.ports = ports(environment_ports ? *environment_ports : DEFAULT_PORTS);
    }
    if (!timeout_from_cli) {
        if (const auto environment_timeout = environment("SNAKE_TIMEOUT_MS")) {
            config.timeout = number(*environment_timeout, "SNAKE_TIMEOUT_MS");
        }
    }
    if (!workers_from_cli) {
        if (const auto environment_workers = environment("SNAKE_WORKERS")) {
            config.workers = number(*environment_workers, "SNAKE_WORKERS");
        }
    }

    if (config.timeout < 50 || config.timeout > MAX_TIMEOUT) {
        throw std::runtime_error("Timeout must be 50-5000 ms");
    }
    if (config.workers < 1 || config.workers > MAX_WORKERS) {
        throw std::runtime_error("Workers must be 1-64");
    }
    return config;
}
} // namespace

int main(int argc,char** argv) {
 try {
#ifdef _WIN32
    WSADATA data{}; int wsa=WSAStartup(MAKEWORD(2,2),&data);
    if(wsa)throw std::runtime_error("Winsock initialization failed");
#endif
    auto c=parse(argc,argv); auto ips=targets(c.target);
    if(static_cast<std::uint64_t>(ips.size())*c.ports.size()>MAX_PROBES)throw std::runtime_error("Scan exceeds 32,768 host-port probes");
    std::vector<Host> hosts(ips.size());
    for (std::size_t i = 0; i < ips.size(); ++i) {
        hosts[i].ip = ips[i];
        hosts[i].open.reserve(c.ports.size());
    }
    auto started=timestamp();
    auto start=std::chrono::steady_clock::now(); std::atomic<std::size_t> next{0};
    unsigned n=std::min<unsigned>(c.workers,static_cast<unsigned>(ips.size()));
    std::vector<std::thread> pool;
    pool.reserve(n);
    try {
        for (unsigned k = 0; k < n; ++k) {
            pool.emplace_back([&] {
                for (;;) {
                    const auto i = next.fetch_add(1);
                    if (i >= hosts.size()) break;
                    for (const auto port : c.ports) {
                        if (openTcp(hosts[i].ip, port, c.timeout)) hosts[i].open.push_back(port);
                    }
                }
            });
        }
    } catch (...) {
        for (auto& thread : pool) {
            if (thread.joinable()) thread.join();
        }
        throw;
    }
    for (auto& thread : pool) thread.join();
    auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count();
    std::size_t count=0,withOpen=0;
    for(auto& h:hosts){count+=h.open.size();if(!h.open.empty())++withOpen;}
    std::cout<<"SNAKE "<<VERSION<<" | "<<c.target<<" | hosts="<<hosts.size()<<" open_ports="<<count<<" hosts_with_open_ports="<<withOpen<<" elapsed_ms="<<elapsed<<"\n";
    for(auto& h:hosts)for(auto p:h.open)std::cout<<ipText(h.ip)<<" "<<p<<"/tcp "<<service(p)<<" ["<<level(p)<<"]\n";
    std::cout<<"Review indicators only; open ports are not proof of compromise. TCP attempts may be logged.\n";
    if(!c.report.empty()) {
        std::ofstream f(c.report);
        if(!f)throw std::runtime_error("Cannot open report output: "+c.report);
        auto done=timestamp();
        f<<"{\n  \"schema_version\":1,\n  \"scanner\":\"SNAKE\",\n  \"scan_mode\":\"TCP connect\",\n  \"scope_policy\":\"RFC1918 private IPv4 and loopback only\",\n  \"target_cidr\":\""<<c.target<<"\",\n  \"started_at\":\""<<started<<"\",\n  \"completed_at\":\""<<done<<"\",\n  \"duration_ms\":"<<elapsed<<",\n  \"timeout_ms\":"<<c.timeout<<",\n  \"workers\":"<<c.workers<<",\n  \"requested_ports\":[";
        bool first=true; for(auto p:c.ports){if(!first)f<<",";f<<p;first=false;}
        f<<"],\n  \"summary\":{\"hosts_scanned\":"<<hosts.size()<<",\"hosts_with_open_ports\":"<<withOpen<<",\"open_ports_found\":"<<count<<"},\n  \"hosts\":[\n";
        for(std::size_t i=0;i<hosts.size();++i) {
            if(i)f<<",\n";
            f<<"    {\"ip\":\""<<ipText(hosts[i].ip)<<"\",\"open_ports\":[";
            for(std::size_t j=0;j<hosts[i].open.size();++j) {
                auto p=hosts[i].open[j]; if(j)f<<",";
                f<<"{\"port\":"<<p<<",\"service\":\""<<service(p)<<"\",\"severity\":\""<<level(p)<<"\",\"indicator\":\"Review service exposure and access controls\"}";
            }
            f<<"]}";
        }
        f<<"\n  ]\n}\n";
        if(!f)throw std::runtime_error("Failed writing report");
        std::cout<<"JSON report: "<<c.report<<"\n";
    }
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
 } catch(const std::exception& e) {
    std::cerr<<"SNAKE error: "<<e.what()<<"\n";
#ifdef _WIN32
    WSACleanup();
#endif
    return 2;
 }
}
