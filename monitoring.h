#pragma once
#include <string>
#include <vector>

namespace Monitoring {
    struct FirewallRecord {
        std::string date, time, action, protocol, sourceIP, destinationIP;
        std::string sourcePort, destinationPort;
    };

    std::string windowsFirewallLogPath();
    std::vector<FirewallRecord> readRecords();
    void showRecentEntries(int count);
}
