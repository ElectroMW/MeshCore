// A board and a radio that a test can feed and read.
#pragma once
#include <Arduino.h>
#include <Mesh.h>
#include <helpers/ArduinoHelpers.h>
#include <helpers/SensorManager.h>
#include <helpers/SimpleMeshTables.h>
#include <helpers/TxPower.h>
#include <deque>
#include <vector>
struct Board : public mesh::MainBoard { bool rebooted=false; uint16_t getBattMilliVolts() override {return 4000;} const char* getManufacturerName() const override {return "host";} void reboot() override {rebooted=true;} uint8_t getStartupReason() const override {return 0;} template<class T> void attachDynamicPrefs(T){} };
struct Driver : public mesh::Radio {
  std::deque<std::vector<uint8_t>> in; std::vector<std::vector<uint8_t>> out; std::vector<int8_t> out_dbm; bool busy=false; int8_t tx=22; bool ok=true;
  int recvRaw(uint8_t* b,int sz) override { if(in.empty())return 0; auto v=in.front();in.pop_front(); memcpy(b,v.data(),v.size()); return v.size(); }
  uint32_t getEstAirtimeFor(int) override {return 1;} float packetScore(float,int) override {return 1;}
  bool startSendRaw(const uint8_t*b,int n) override {out.emplace_back(b,b+n);out_dbm.push_back(tx);return true;} bool isSendComplete() override {return true;} void onSendFinished() override {}
  bool isInRecvMode() const override {return true;}
  void setTxPower(int8_t p){ok=p<=(TX_POWER_MAX_DBM<22?TX_POWER_MAX_DBM:22);if(ok)tx=p;} bool lastTxPowerOk()const{return ok;} bool txPowerBusy()const{return false;}
  void setParams(float,float,uint8_t,uint8_t){} bool setRxBoostedGainMode(bool){return true;} bool getRxBoostedGainMode()const{return true;} void resetStats(){} bool supportsRxBoostedGain()const{return true;}
  uint32_t getPacketsRecv()const{return 0;} uint32_t getPacketsSent()const{return 0;} uint32_t getPacketsRecvErrors()const{return 0;}
  bool configSideDetectors(const uint8_t*,int){return true;} template<class...A> bool configSideDetectors(A...){return true;}
};
extern Board board; extern Driver radio_driver; extern VolatileRTCClock rtc_clock; extern SensorManager sensors;
mesh::LocalIdentity radio_new_identity();
