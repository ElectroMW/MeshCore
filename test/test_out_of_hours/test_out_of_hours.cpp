#include <gtest/gtest.h>
#include <string>
#include <helpers/OutOfHours.h>
#include <Utils.h>

namespace {
constexpr uint32_t MIDNIGHT = 1767225600;
constexpr uint32_t HOUR = 3600;
constexpr uint32_t DAY = 24 * HOUR;

class FixedRng : public mesh::RNG {
public:
  uint32_t value = 0;
  unsigned draws = 0;

  void random(uint8_t* dest, size_t size) override {
    EXPECT_EQ(size, sizeof(value));
    memcpy(dest, &value, size);
    ++draws;
  }
};

TEST(OutOfHoursTest, EqualHoursAndUnsetClockKeepOriginalDelay) {
  FixedRng rng;
  OutOfHours window;
  EXPECT_EQ(window.delayMillis(MIDNIGHT, 1234, rng), 1234u);
  window.begin = 22;
  window.end = 5;
  EXPECT_EQ(window.delayMillis(MIDNIGHT - 1, 1234, rng), 1234u);
  EXPECT_EQ(rng.draws, 0u);
}

TEST(OutOfHoursTest, MidnightWindowEndsAtFiveWithNoOutOfWindowJitter) {
  FixedRng rng;
  OutOfHours window{22, 5, 0};
  EXPECT_EQ(window.delayMillis(MIDNIGHT + 22 * HOUR, 0, rng), 0u);
  EXPECT_EQ(window.delayMillis(MIDNIGHT + 5 * HOUR - 1, 0, rng), 0u);
  EXPECT_EQ(rng.draws, 0u);

  const uint32_t now = MIDNIGHT + 5 * HOUR;
  EXPECT_EQ(window.delayMillis(now, 0, rng), 17 * HOUR * 1000);
  rng.value = 7 * HOUR - 1;
  EXPECT_EQ(now + window.delayMillis(now, 0, rng) / 1000,
            MIDNIGHT + DAY + 5 * HOUR - 1);
  rng.value = 7 * HOUR;
  EXPECT_EQ(window.delayMillis(now, 0, rng), 17 * HOUR * 1000);
}

TEST(OutOfHoursTest, DaytimeWindowUsesTheNominalDueTimeAcrossDays) {
  FixedRng rng;
  OutOfHours window{13, 16, 0};
  const uint32_t now = MIDNIGHT + 12 * HOUR;
  EXPECT_EQ(window.delayMillis(now, HOUR * 1000, rng), HOUR * 1000);
  EXPECT_EQ(window.delayMillis(now, (DAY + 4 * HOUR) * 1000 + 750, rng),
            (2 * DAY + HOUR) * 1000);
}

TEST(OutOfHoursTest, OnlyTheFirstAdvertAfterAStartIgnoresTheWindow) {
  FixedRng rng;
  OutOfHours window{0, 6, 0};
  const uint32_t noon = MIDNIGHT + 12 * HOUR;
  // Scheduled at a midnight restart with a 12 hour interval, then due at noon.
  EXPECT_EQ(window.advertDelayMillis(MIDNIGHT, 12 * HOUR * 1000, false, rng), 12 * HOUR * 1000);
  EXPECT_EQ(window.advertDelayMillis(noon, 0, false, rng), 0u);
  EXPECT_EQ(rng.draws, 0u);
  // Once one was sent, both steps wait for the next midnight.
  EXPECT_EQ(window.advertDelayMillis(MIDNIGHT, 12 * HOUR * 1000, true, rng), DAY * 1000);
  EXPECT_EQ(window.advertDelayMillis(noon, 0, true, rng), 12 * HOUR * 1000);
}

// A node that restarts every midnight, run through both steps the way MyMesh does.
TEST(OutOfHoursTest, ANodeThatRestartsDailyStillSendsAdverts) {
  FixedRng rng;
  rng.value = 3 * HOUR;
  OutOfHours window{0, 6, 0};
  for (bool exempt : {false, true}) {
    int sent = 0, outside = 0;
    for (int day = 0; day < 10; day++) {
      const uint32_t start = MIDNIGHT + day * DAY;
      bool done = !exempt;   // without the exemption, every advert is treated as a later one
      uint32_t due = start + window.advertDelayMillis(start, 5 * HOUR * 1000 * 2, done, rng) / 1000;
      while (due < start + DAY) {
        const uint32_t wait = window.advertDelayMillis(due, 0, done, rng) / 1000;
        if (wait) { due += wait; continue; }
        sent++;
        if (due % DAY >= 6 * HOUR) outside++;
        done = true;
        due += window.advertDelayMillis(due, 10 * HOUR * 1000, done, rng) / 1000;
      }
    }
    EXPECT_EQ(sent, exempt ? 10 : 0);
    EXPECT_EQ(outside, exempt ? 10 : 0);   // one by day per start, never more
  }
}

TEST(OutOfHoursTest, AdvertDeadlineWrapsAndNeverUsesTheDisabledSentinel) {
  EXPECT_EQ(OutOfHours::deadline(UINT32_MAX - 999, 1000), 1u);
  EXPECT_EQ(OutOfHours::deadline(UINT32_MAX - 999, 1500), 500u);
  EXPECT_EQ(OutOfHours::deadline(100, 500), 600u);
}

TEST(OutOfHoursTest, AutomaticWindowFollowsSeparateCoordinateUpdates) {
  OutOfHours window;
  EXPECT_FALSE(window.setFromPosition(0, 0));
  EXPECT_FALSE(window.setFromPosition(51, 181));
  ASSERT_TRUE(window.setFromPosition(52, 0));
  EXPECT_EQ(window.begin, 0);
  EXPECT_EQ(window.end, 6);
  ASSERT_TRUE(window.setFromPosition(52, -75));
  EXPECT_EQ(window.begin, 5);
  EXPECT_EQ(window.end, 11);
  ASSERT_TRUE(window.setFromPosition(52, 30));
  EXPECT_EQ(window.begin, 22);
  EXPECT_EQ(window.end, 4);
  EXPECT_FALSE(window.setFromPosition(53, 30));
  EXPECT_EQ(window.auto_set, 1);
}

TEST(OutOfHoursTest, PositionPreservesManualAndDisabledWindows) {
  OutOfHours fixed{22, 5, 0};
  EXPECT_FALSE(fixed.setFromPosition(52, -75));
  EXPECT_EQ(fixed.begin, 22);
  EXPECT_EQ(fixed.end, 5);

  OutOfHours disabled{0, 0, 0};
  EXPECT_FALSE(disabled.setFromPosition(52, -75));
  EXPECT_EQ(disabled.begin, 0);
  EXPECT_EQ(disabled.end, 0);
}

class MemoryStream : public Stream {
public:
  std::string text;
  size_t position = 0;
  size_t write(uint8_t byte) override {
    text.push_back(static_cast<char>(byte));
    return 1;
  }
  int available() override { return text.size() - position; }
  int read() override { return available() ? text[position++] : -1; }
};

TEST(OutOfHoursTest, VersionedSettingsRoundTrip) {
  MemoryStream stream;
  const OutOfHours configured{22, 5, 0};
  ASSERT_TRUE(configured.saveSettings(stream));
  EXPECT_EQ(stream.text, "{\"version\":1,\"begin\":22,\"end\":5,\"auto_set\":0}");
  OutOfHours restored;
  ASSERT_TRUE(restored.loadSettings(stream));
  EXPECT_EQ(restored.begin, 22);
  EXPECT_EQ(restored.end, 5);
  EXPECT_EQ(restored.auto_set, 0);

  stream.position = 0;
  stream.text = "{\"version\":2,\"begin\":12,\"end\":18,\"auto_set\":1}";
  EXPECT_FALSE(restored.loadSettings(stream));
  EXPECT_EQ(restored.begin, 22);
}

TEST(OutOfHoursTest, SettingsRejectMalformedOrOutOfRangeValues) {
  uint8_t value = 7;
  for (const char* input : {"", "-1", "24", "256", "five", "5x"}) {
    EXPECT_FALSE(OutOfHours::parseSetting(input, 23, value)) << input;
    EXPECT_EQ(value, 7);
  }
  EXPECT_TRUE(OutOfHours::parseSetting("23", 23, value));
  EXPECT_EQ(value, 23);
  EXPECT_FALSE(OutOfHours::parseSetting("2", 1, value));
  EXPECT_TRUE(OutOfHours::parseSetting("0", 1, value));
  EXPECT_EQ(value, 0);
}
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
