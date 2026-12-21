#include "detection.h"
#include "monitoring.h"
#include "firewall.h"
#include "logging.h"
#include <iostream>
#include <map>
#include <sstream>
#include <ctime>

namespace {
    // Convert the Windows firewall log date/time to epoch seconds.
    // The standard log normally uses yyyy-mm-dd and hh:mm:ss.
    std::time_t parseLogTime(const std::string& date, const std::string& time) {
        std::tm tm{};
        std::istringstream in(date + " " + time);
        in >> tm.tm_year;
        // Parse explicitly to avoid locale-dependent date formats.
        int y=0, m=0, d=0, hh=0, mm=0, ss=0;
        char c1=0,c2=0,c3=0,c4=0;
        std::istringstream ds(date);
        ds >> y >> c1 >> m >> c2 >> d;
        std::istringstream ts(time);
        ts >> hh >> c3 >> mm >> c4 >> ss;
        if (!ds || !ts || c1!='-' || c2!='-' || c3!=':' || c4!=':') return 0;
        tm = {};
        tm.tm_year = y - 1900; tm.tm_mon = m - 1; tm.tm_mday = d;
        tm.tm_hour = hh; tm.tm_min = mm; tm.tm_sec = ss;
        return std::mktime(&tm);
    }

    bool isPrivateIPv4(const std::string& ip) {
        // Automatic blocking is restricted to RFC1918 private IPv4 sources,
        // appropriate for the isolated student lab. Public IPs are not auto-blocked.
        return ip.rfind("10.", 0) == 0 ||
               ip.rfind("192.168.", 0) == 0 ||
               (ip.rfind("172.", 0) == 0 && [&] {
                   int second = 0;
                   auto dot = ip.find('.');
                   if (dot == std::string::npos) return false;
                   auto next = ip.find('.', dot + 1);
                   try { second = std::stoi(ip.substr(dot + 1, next - dot - 1)); } catch (...) { return false; }
                   return second >= 16 && second <= 31;
               }());
    }
}

namespace Detection {
    void scanOnce(const Config& config) {
        auto records = Monitoring::readRecords();
        if (records.empty()) { std::cout << "No blocked records available for analysis.\n"; return; }

        std::map<std::string, std::vector<std::time_t>> attempts;
        for (const auto& r : records) {
            std::time_t t = parseLogTime(r.date, r.time);
            if (t != 0) attempts[r.sourceIP].push_back(t);
        }

        std::time_t now = std::time(nullptr);
        bool found = false;
        for (auto& item : attempts) {
            auto& times = item.second;
            int recent = 0;
            for (auto t : times) if (now - t <= config.windowSeconds && now - t >= -5) ++recent;
            if (recent >= config.threshold) {
                found = true;
                std::cout << "[ALERT] " << item.first << " generated " << recent
                          << " blocked attempts in approximately " << config.windowSeconds << " seconds.\n";
                Logging::writeEvent("SUSPICIOUS_ACTIVITY", item.first,
                    std::to_string(recent) + " DROP records within detection window");
            }
        }
        if (!found) std::cout << "No source met the configured threshold (" << config.threshold
                              << " blocked records in " << config.windowSeconds << " seconds).\n";
    }
}
