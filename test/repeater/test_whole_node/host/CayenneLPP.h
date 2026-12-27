#pragma once
#include <cstdint>
#include <cstddef>
class CayenneLPP { uint8_t b[8]; public: explicit CayenneLPP(size_t){} void reset(){} uint8_t* getBuffer(){return b;} uint8_t getSize(){return 0;} template<class...A> uint8_t addVoltage(A...){return 1;} template<class...A> uint8_t addTemperature(A...){return 1;} };
