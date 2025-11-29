#ifndef EVALSYNC_UTILS_HPP
#define EVALSYNC_UTILS_HPP

#include <iostream>
#include <iomanip>
#include <chrono>
#include <ctime>

std::string getTimestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm* localTime = std::localtime(&tt);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                now.time_since_epoch()) % 1000;
    
    std::ostringstream oss;
    oss << std::put_time(localTime, "%Y-%m-%d %H:%M:%S") << "."
        << std::setfill('0') << std::setw(3) << ms.count();
    return oss.str();
}


#endif