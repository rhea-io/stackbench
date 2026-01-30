#include <chrono>

#include <gtest/gtest.h>
#include <evalsync.h>

class SyncTest : public ::testing::Test {
protected:
    void SetUp() override {
        int ret = system("evalsyncli server --experiment-id testtest --verbose &");
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }

    void TearDown() override {
        int ret = system("pkill -f 'evalsyncli'");
    }
};

class SyncEnvTest : public SyncTest {
protected:
    void SetUp() override {
        SyncTest::SetUp();
        original_experiment_id = getenv("EVALSYNC_EXPERIMENT_ID");
        setenv("EVALSYNC_EXPERIMENT_ID", "testtest", 1);

        original_client_id = getenv("EVALSYNC_CLIENT_ID");
        setenv("EVALSYNC_CLIENT_ID", "client", 1);

        original_verbose = getenv("EVALSYNC_VERBOSE");
        setenv("EVALSYNC_VERBOSE", "1", 1);
    }

    void TearDown() override {
        SyncTest::TearDown();
        if (original_experiment_id != nullptr) {
            setenv("EVALSYNC_EXPERIMENT_ID", original_experiment_id, 1);
        } else {
            unsetenv("EVALSYNC_EXPERIMENT_ID");
        }
        if (original_client_id != nullptr) {
            setenv("EVALSYNC_CLIENT_ID", original_client_id, 1);
        } else {
            unsetenv("EVALSYNC_CLIENT_ID");
        }
        if (original_verbose != nullptr) {
            setenv("EVALSYNC_VERBOSE", original_verbose, 1);
        } else {
            unsetenv("EVALSYNC_VERBOSE");
        }
    }

    const char* original_experiment_id = nullptr;
    const char* original_client_id = nullptr;
    const char* original_verbose = nullptr;
};

TEST_F(SyncTest, Normal) {
    evalsync_init("testtest", "client", true);
    ASSERT_EQ(evalsync_ready(), 0);
    ASSERT_EQ(evalsync_wait_for_start(), 0);
    ASSERT_EQ(evalsync_measure_start(), 0);
    ASSERT_EQ(evalsync_measure_end(), 0);
    auto start = std::chrono::high_resolution_clock::now();
    ASSERT_EQ(evalsync_wait_for_stop(), 0);
    auto end = std::chrono::high_resolution_clock::now();

    auto duration = std::chrono::duration_cast<std::chrono::seconds>(end - start);
    ASSERT_GT(duration.count(), 9);
}

TEST_F(SyncEnvTest, Normal) {
    evalsync_init_env();
    ASSERT_EQ(evalsync_ready(), 0);
    ASSERT_EQ(evalsync_wait_for_start(), 0);
    ASSERT_EQ(evalsync_measure_start(), 0);
    ASSERT_EQ(evalsync_measure_end(), 0);
    auto start = std::chrono::high_resolution_clock::now();
    ASSERT_EQ(evalsync_wait_for_stop(), 0);
    auto end = std::chrono::high_resolution_clock::now();

    auto duration = std::chrono::duration_cast<std::chrono::seconds>(end - start);
    ASSERT_GT(duration.count(), 9);
}
