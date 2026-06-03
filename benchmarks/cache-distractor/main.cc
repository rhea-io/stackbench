#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <string>

constexpr size_t CACHE_LINE_BYTES = 64;
constexpr size_t CACHE_LINE_DOUBLES = CACHE_LINE_BYTES / sizeof(double);
constexpr size_t DEFAULT_BUFFER_SIZE = 2 * 1024 * 1024;
constexpr size_t DEFAULT_WRITE_GAP = 8;
constexpr size_t LOOP_UNROLL = 8;

struct Options {
    size_t bufferSizeBytes = DEFAULT_BUFFER_SIZE;
    size_t writeGap = DEFAULT_WRITE_GAP;
};

void printUsage(const char* program) {
    std::cout << "Usage: " << program << " [options]\n"
              << "\n"
              << "Options:\n"
              << "  --buffer-size N  Buffer size in bytes (default: " << DEFAULT_BUFFER_SIZE << ")\n"
              << "  --write-gap N    Read N elements behind each write (default: "
              << DEFAULT_WRITE_GAP << ")\n"
              << "  -h, --help       Show this help message\n";
}

bool parseSize(const char* value, size_t& output) {
    std::string input = value;
    if (input.empty()) {
        return false;
    }

    for (char c : input) {
        if (c < '0' || c > '9') {
            return false;
        }
    }

    char* end = nullptr;
    unsigned long long parsed = std::strtoull(value, &end, 10);
    if (end == value || *end != '\0') {
        return false;
    }

    if (parsed > std::numeric_limits<size_t>::max()) {
        return false;
    }

    output = static_cast<size_t>(parsed);
    return true;
}

bool parseOptions(int argc, char** argv, Options& options) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            printUsage(argv[0]);
            std::exit(0);
        }

        if (arg == "--buffer-size" || arg == "--write-gap") {
            if (i + 1 >= argc) {
                std::cerr << arg << " requires a value\n";
                return false;
            }

            size_t parsed = 0;
            if (!parseSize(argv[++i], parsed)) {
                std::cerr << arg << " must be an unsigned integer\n";
                return false;
            }

            if (arg == "--buffer-size") {
                options.bufferSizeBytes = parsed;
            } else {
                options.writeGap = parsed;
            }
            continue;
        }

        std::cerr << "Unknown option: " << arg << "\n";
        return false;
    }

    if (options.bufferSizeBytes == 0) {
        std::cerr << "--buffer-size must be greater than zero\n";
        return false;
    }

    return true;
}

inline void touchCacheLine(volatile double* rawBuffer, size_t writeIndex, size_t readIndex) {
    rawBuffer[writeIndex] = 1.0 + rawBuffer[readIndex];
}

inline void touchCacheLinesUnrolled(volatile double* rawBuffer, size_t writeIndex, size_t readIndex) {
    touchCacheLine(rawBuffer, writeIndex, readIndex);
    touchCacheLine(rawBuffer, writeIndex + CACHE_LINE_DOUBLES, readIndex + CACHE_LINE_DOUBLES);
    touchCacheLine(rawBuffer, writeIndex + 2 * CACHE_LINE_DOUBLES, readIndex + 2 * CACHE_LINE_DOUBLES);
    touchCacheLine(rawBuffer, writeIndex + 3 * CACHE_LINE_DOUBLES, readIndex + 3 * CACHE_LINE_DOUBLES);
    touchCacheLine(rawBuffer, writeIndex + 4 * CACHE_LINE_DOUBLES, readIndex + 4 * CACHE_LINE_DOUBLES);
    touchCacheLine(rawBuffer, writeIndex + 5 * CACHE_LINE_DOUBLES, readIndex + 5 * CACHE_LINE_DOUBLES);
    touchCacheLine(rawBuffer, writeIndex + 6 * CACHE_LINE_DOUBLES, readIndex + 6 * CACHE_LINE_DOUBLES);
    touchCacheLine(rawBuffer, writeIndex + 7 * CACHE_LINE_DOUBLES, readIndex + 7 * CACHE_LINE_DOUBLES);
}

void runDistractor(volatile double* rawBuffer, size_t bufferSize, size_t readOffset) {
    constexpr size_t unrolledElements = CACHE_LINE_DOUBLES * LOOP_UNROLL;

    while (true) {
        size_t writeIndex = 0;
        size_t readIndex = readOffset;

        while (writeIndex + unrolledElements <= bufferSize && readIndex + unrolledElements <= bufferSize) {
            touchCacheLinesUnrolled(rawBuffer, writeIndex, readIndex);
            writeIndex += unrolledElements;
            readIndex += unrolledElements;
        }

        while (writeIndex < bufferSize && readIndex < bufferSize) {
            touchCacheLine(rawBuffer, writeIndex, readIndex);
            writeIndex += CACHE_LINE_DOUBLES;
            readIndex += CACHE_LINE_DOUBLES;
        }

        if (readIndex >= bufferSize) {
            readIndex -= bufferSize;
        }

        while (writeIndex + unrolledElements <= bufferSize && readIndex + unrolledElements <= bufferSize) {
            touchCacheLinesUnrolled(rawBuffer, writeIndex, readIndex);
            writeIndex += unrolledElements;
            readIndex += unrolledElements;
        }

        while (writeIndex < bufferSize) {
            touchCacheLine(rawBuffer, writeIndex, readIndex);
            writeIndex += CACHE_LINE_DOUBLES;
            readIndex += CACHE_LINE_DOUBLES;
        }
    }
}

int main(int argc, char** argv) {
    Options options;
    if (!parseOptions(argc, argv, options)) {
        printUsage(argv[0]);
        return 1;
    }

    const size_t bufferSize = options.bufferSizeBytes / sizeof(double);
    if (bufferSize == 0) {
        std::cerr << "--buffer-size must be at least " << sizeof(double) << " bytes\n";
        return 1;
    }

    if (bufferSize > std::numeric_limits<size_t>::max() / sizeof(double)) {
        std::cerr << "--buffer-size is too large\n";
        return 1;
    }

    void* allocation = nullptr;
    if (posix_memalign(&allocation, CACHE_LINE_BYTES, bufferSize * sizeof(double)) != 0) {
        std::cerr << "failed to allocate cache-line-aligned buffer\n";
        return 1;
    }

    std::unique_ptr<double, decltype(&std::free)> buffer(static_cast<double*>(allocation), &std::free);
    std::fill_n(buffer.get(), bufferSize, 0.0);

    volatile double* rawBuffer = buffer.get();
    const size_t readOffset = (bufferSize - (options.writeGap % bufferSize)) % bufferSize;

    runDistractor(rawBuffer, bufferSize, readOffset);
}
