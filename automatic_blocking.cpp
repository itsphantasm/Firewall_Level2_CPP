#include "automatic_blocking.h"
#include "monitoring.h"
#include "firewall.h"
#include "logging.h"
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <ctime>
#include <chrono>
#include <limits>
#if defined(_WIN32) && defined(__MINGW32__) && !defined(__MINGW64_VERSION_MAJOR)
#include <windows.h>
#else
#include <thread>
#endif

namespace {
    std::time_t parseTime(const std::string& date, const std::string& time) {
        int y=0,m=0,d=0,hh=0,mm=0,ss=0; char a=0,b=0,c=0,e=0;
        std::istringstream ds(date), ts(time);
        ds >> y >> a >> m >> b >> d;
        ts >> hh >> c >> mm >> e >> ss;
        if (!ds || !ts || a!='-' || b!='-' || c!=':' || e!=':') return 0;
        std::tm tm{}; tm.tm_year=y-1900; tm.tm_mon=m-1; tm.tm_mday=d;
        tm.tm_hour=hh; tm.tm_min=mm; tm.tm_sec=ss;
        return std::mktime(&tm);
    }

    bool isPrivateIPv4(const std::string& ip) {
        if (ip.rfind("10.",0)==0 || ip.rfind("192.168.",0)==0) return true;
        if (ip.rfind("172.",0)==0) {
            auto p1=ip.find('.'), p2=ip.find('.',p1+1);
            if (p2==std::string::npos) return false;
            try { int n=std::stoi(ip.substr(p1+1,p2-p1-1)); return n>=16 && n<=31; }
            catch (...) { return false; }
        }
        return false;
    }
}

namespace AutomaticBlocking {
    void run(const Detection::Config& config) {
        std::cout << "\nAutomatic monitoring started. Press Ctrl+C to stop.\n"
                  << "Policy: " << config.threshold << " blocked records within "
                  << config.windowSeconds << " seconds; only private IPv4 sources are auto-blocked.\n";
        std::set<std::string> alreadyBlocked;

        while (true) {
            auto records = Monitoring::readRecords();
            std::map<std::string, int> counts;
            std::time_t now = std::time(nullptr);

            for (const auto& r : records) {
                std::time_t t = parseTime(r.date, r.time);
                if (t != 0 && now - t <= config.windowSeconds && now - t >= -5)
                    ++counts[r.sourceIP];
            }

            for (const auto& item : counts) {
                if (item.second >= config.threshold && isPrivateIPv4(item.first)
                    && !alreadyBlocked.count(item.first) && Firewall::validIPv4(item.first)) {
                    std::cout << "[AUTO-BLOCK] " << item.first << " reached " << item.second
                              << " blocked attempts. Creating inbound block rule...\n";
                    if (Firewall::addAutomaticBlock(item.first)) {
                        alreadyBlocked.insert(item.first);
                        Logging::writeEvent("AUTO_BLOCK", item.first,
                            std::to_string(item.second) + " DROP records within " +
                            std::to_string(config.windowSeconds) + " seconds");
                    } else {
                        std::cout << "Could not create rule for " << item.first << ".\n";
                    }
                }
            }

#if defined(_WIN32) && defined(__MINGW32__) && !defined(__MINGW64_VERSION_MAJOR)
            Sleep(static_cast<DWORD>(config.scanIntervalSeconds) * 1000);
#else
            std::this_thread::sleep_for(std::chrono::seconds(config.scanIntervalSeconds));
#endif
        }
    }
}