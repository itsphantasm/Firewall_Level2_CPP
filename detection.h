#pragma once

namespace Detection {
    struct Config {
        int threshold = 8;       // DROP records from one source
        int windowSeconds = 60;  // within this time window
        int scanIntervalSeconds = 5;
    };

    void scanOnce(const Config& config);
}
