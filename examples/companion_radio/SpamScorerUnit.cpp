// The repeaters' spam scorer, compiled into companion builds for ChannelSpam.
// Companion builds take examples/companion_radio/*.cpp, so this one file brings
// the scorer in without touching any variant's build settings.
#include "ChannelSpam.h"
#ifdef WITH_CHANNEL_SPAM
  #undef bit   // LilyGo T3-STM32's build has Arduino's macro here, and the scorer a function of that name
  #include "../simple_repeater/SpamScorer.cpp"
#endif
