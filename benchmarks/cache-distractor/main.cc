#include <cstdlib>
#include <iostream>
#include <limits>
#include <memory>
#include <string>

constexpr size_t DEFAULT_BUFFER_SIZE = 256 * 1024;
constexpr size_t DEFAULT_WRITE_GAP = 8;

struct Options {
    size_t bufferSize = DEFAULT_BUFFER_SIZE;
    size_t writeGap = DEFAULT_WRITE_GAP;
};

void printUsage(const char* program) {
    std::cout << "Usage: " << program << " [options]\n"
              << "\n"
              << "Options:\n"
              << "  --buffer-size N  Number of double elements in the buffer (default: "
              << DEFAULT_BUFFER_SIZE << ")\n"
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
                options.bufferSize = parsed;
            } else {
                options.writeGap = parsed;
            }
            continue;
        }

        std::cerr << "Unknown option: " << arg << "\n";
        return false;
    }

    if (options.bufferSize == 0) {
        std::cerr << "--buffer-size must be greater than zero\n";
        return false;
    }

    return true;
}

int main(int argc, char** argv) {
    Options options;
    if (!parseOptions(argc, argv, options)) {
        printUsage(argv[0]);
        return 1;
    }

    auto buffer = std::make_unique<double[]>(options.bufferSize);
    volatile double* rawBuffer = buffer.get();
    const size_t readOffset = (options.bufferSize - (options.writeGap % options.bufferSize)) % options.bufferSize;

    while(true) {
        for (size_t i = 0; i < options.bufferSize; i += 8) {
            rawBuffer[i] = 1.0 + rawBuffer[(i + readOffset) % options.bufferSize];
        }
    }
}
