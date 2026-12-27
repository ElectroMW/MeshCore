// The channel spam filter saves its files with the repeater's PersistUtil.h, which
// needs this on ESP32. See SpamScorerUnit.cpp.
#if defined(ESP32) && __has_include("../simple_repeater/BootFileIndex.cpp")
  #include "../simple_repeater/BootFileIndex.cpp"
#endif
