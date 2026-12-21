#include "monitoring.h"
#include "firewall.h"
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>

namespace Monitoring {
    std::string windowsFirewallLogPath() {
        return "C:\\Windows\\System32\\LogFiles\\Firewall\\pfirewall.log";
    }

    std::vector<FirewallRecord> readRecords() {
        std::vector<FirewallRecord> records;
        std::ifstream in(windowsFirewallLogPath());
        if (!in) {
            std::cout << "Cannot read Windows Firewall log. Enable blocked-packet logging (menu option 7) and run as Administrator.\n";
            return records;
        }

        std::string line;
        while (std::getline(in, line)) {
            if (line.empty() || line[0] == '#') continue;
            std::istringstream ss(line);
            std::vector<std::string> f;
            std::string token;
            while (ss >> token) f.push_back(token);
            // Standard WFP firewall log columns:
            // date time action protocol src-ip dst-ip src-port dst-port ...
            if (f.size() < 8) continue;
            FirewallRecord r{f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7]};
            if (r.action == "DROP" && Firewall::validIPv4(r.sourceIP)) records.push_back(r);
        }
        return records;
    }

    void showRecentEntries(int count) {
        auto records = readRecords();
        if (records.empty()) { std::cout << "No DROP records found yet. Generate traffic that Windows Firewall blocks, then try again.\n"; return; }
        int start = records.size() > static_cast<size_t>(count) ? static_cast<int>(records.size()) - count : 0;
        std::cout << "\n--- Recent blocked (DROP) firewall log entries ---\n";
        for (int i = start; i < static_cast<int>(records.size()); ++i) {
            const auto& r = records[i];
            std::cout << r.date << ' ' << r.time << " | " << r.protocol
                      << " | " << r.sourceIP << ':' << r.sourcePort
                      << " -> " << r.destinationIP << ':' << r.destinationPort << '\n';
        }
    }
}