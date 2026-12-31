#include "NocReceiver.h"
#include "UTF8Helpers.h"
#include <string.h>

namespace mesh {
namespace noc {
namespace {

bool validGroup(const uint8_t* name, size_t size) {
  if (!size || size > MaxGroupNameSize) return false;
  char text[MaxGroupNameSize + 1];
  for (size_t i = 0; i < size; ++i) {
    if (name[i] < 0x20 || name[i] == 0x7F) return false;
    text[i] = static_cast<char>(name[i]);
  }
  text[size] = 0;
  return validUtf8PrefixLength(text, size) == size;
}

bool readBlock(const uint8_t* bytes, size_t size, size_t& offset, TargetBlock& block) {
  if (offset >= size || size - offset < 2) return false;
  const uint8_t descriptor = bytes[offset++];
  block.kind = descriptor >> 6;
  block.selectorSize = descriptor & 0x3F;
  block.rulesSize = bytes[offset++];
  if (!block.rulesSize || block.selectorSize + block.rulesSize > size - offset) return false;
  block.selector = bytes + offset;
  block.rules = block.selector + block.selectorSize;
  offset += block.selectorSize + block.rulesSize;
  if (block.kind == 0) return block.selectorSize <= PublicKeySize;
  if (block.kind == 1) return validGroup(block.selector, block.selectorSize);
  return true;
}

}  // namespace

bool Part::checkpoint() const {
  const auto& enrolled = _receiver->_publishers[_receiver->publisherIndex(publisher)];
  return revision == enrolled.revision || !_receiver->_saveRevision ||
         _receiver->_saveRevision(_receiver->_saveContext, publisher, revision);
}

bool Part::nextTarget(size_t& offset, TargetBlock& block) const {
  while (readBlock(_blocks, _size, offset, block)) {
    if (_receiver->matches(block)) return true;
  }
  return false;
}

void Receiver::setLocalKey(const uint8_t* key) { memcpy(_localKey, key, PublicKeySize); }

size_t Receiver::publisherIndex(const uint8_t* key) const {
  for (size_t i = 0; i < _publisherCount; ++i) {
    if (memcmp(_publishers[i].key, key, PublicKeySize) == 0) return i;
  }
  return _publisherCount;
}

bool Receiver::addPublisher(const uint8_t* key, uint32_t savedRevision) {
  const uint8_t zero[PublicKeySize] = {};
  if (_publisherCount == MaxPublishers || publisherIndex(key) != _publisherCount ||
      memcmp(key, zero, PublicKeySize) == 0) return false;
  Publisher& publisher = _publishers[_publisherCount++];
  publisher = Publisher{};
  publisher.revision = savedRevision;
  memcpy(publisher.key, key, PublicKeySize);
  return true;
}

bool Receiver::removePublisher(const uint8_t* key) {
  const size_t index = publisherIndex(key);
  if (index == _publisherCount) return false;
  for (size_t i = 0; i < _handlerCount; ++i) _handlers[i]->publisherRemoved(_publishers[index].key);
  for (size_t i = index + 1; i < _publisherCount; ++i) _publishers[i - 1] = _publishers[i];
  _publishers[--_publisherCount] = Publisher{};
  return true;
}

bool Receiver::addGroup(const char* group) {
  const size_t size = strlen(group);
  if (_groupCount == MaxGroups || !validGroup(reinterpret_cast<const uint8_t*>(group), size)) return false;
  for (size_t i = 0; i < _groupCount; ++i) if (strcmp(_groups[i], group) == 0) return false;
  memcpy(_groups[_groupCount++], group, size + 1);
  return true;
}

bool Receiver::removeGroup(const char* group) {
  for (size_t i = 0; i < _groupCount; ++i) {
    if (strcmp(_groups[i], group) != 0) continue;
    for (size_t j = i + 1; j < _groupCount; ++j) strcpy(_groups[j - 1], _groups[j]);
    _groups[--_groupCount][0] = 0;
    return true;
  }
  return false;
}

bool Receiver::addHandler(Handler& handler) {
  if (_handlerCount == MaxHandlers) return false;
  for (size_t i = 0; i < _handlerCount; ++i) if (_handlers[i] == &handler) return false;
  _handlers[_handlerCount++] = &handler;
  return true;
}

bool Receiver::matches(const TargetBlock& block) const {
  if (block.kind == 0) return memcmp(_localKey, block.selector, block.selectorSize) == 0;
  if (block.kind != 1) return false;
  for (size_t i = 0; i < _groupCount; ++i) {
    if (strlen(_groups[i]) == block.selectorSize &&
        memcmp(_groups[i], block.selector, block.selectorSize) == 0) return true;
  }
  return false;
}

Result Receiver::receiveGroupData(const uint8_t* key, const uint8_t* data, size_t size, uint32_t* verifiedRevision) {
  if (verifiedRevision) *verifiedRevision = 0;
  _current = false;
  if (size < 3 || size % 16) return Result::Invalid;
  const uint16_t app = uint16_t(data[0]) | uint16_t(data[1]) << 8;
  const size_t length = data[2];
  if (app != ApplicationId || length > size - 3 || size - 3 - length >= 16) return Result::Invalid;
  for (size_t i = length + 3; i < size; ++i) if (data[i] != 0) return Result::Invalid;
  return receive(key, data + 3, length, verifiedRevision);
}

void Receiver::setClock(ReadClock clock, void* context, uint32_t earliest) {
  _readClock = clock;
  _clockContext = context;
  _earliestTime = earliest;
}

void Receiver::setClockCheck(bool on) {
  if (on && !_clockCheck) {
    for (size_t i = 0; i < _publisherCount; ++i) {
      _publishers[i].revision = 0;
      _publishers[i].parts = 0;
      _publishers[i].total = 0;
      _publishers[i].newest = 0;
      _publishers[i].floor = 0;
      _publishers[i].candidate = 0;
      _publishers[i].provisional = false;
    }
  }
  _clockCheck = on;
}

void Receiver::setFeedFloor(bool on) {
  if (on != _feedFloor) {
    for (size_t i = 0; i < _publisherCount; ++i) forgetFloor(_publishers[i]);
  }
  _feedFloor = on;
}

// The floor, and a revision applied under it: a poisoned future one must not hold for good.
void Receiver::forgetFloor(Publisher& publisher) {
  publisher.floor = 0;
  publisher.candidate = 0;
  if (publisher.provisional) {
    publisher.revision = 0;
    publisher.parts = 0;
    publisher.total = 0;
    publisher.provisional = false;
  }
}

// A part's age while the clock is unset, judged by the feed time floor (see FeedFloorMillis).
Result Receiver::floorAge(Publisher& publisher, uint32_t revision, uint32_t uptime) {
  if (publisher.floor && uptime - publisher.floorMillis >= FeedFloorMillis) forgetFloor(publisher);
  if (_earliestTime > MaxPartAgeSeconds && revision < _earliestTime - MaxPartAgeSeconds) return Result::TooOld;
  if (!publisher.floor) return Result::Applied;
  if (revision < publisher.floor) return Result::TooOld;
  const uint32_t rise = (uptime - publisher.floorMillis) / 1000 + MaxPartAheadSeconds;
  if (revision - publisher.floor <= rise) return Result::Applied;
  // Too new for the floor. Does it agree with the candidate: as far past it as the uptime since?
  if (publisher.candidate) {
    const int64_t gap = int64_t(revision) - int64_t(publisher.candidate) -
                        int64_t((uptime - publisher.candidateMillis) / 1000);
    if (gap <= int64_t(MaxPartAheadSeconds) && gap >= -int64_t(MaxPartAheadSeconds)) {
      publisher.candidate = 0;
      return Result::Applied;
    }
  }
  publisher.candidate = revision;
  publisher.candidateMillis = uptime;
  return Result::TooNew;
}

Handler* Receiver::findHandler(uint8_t schema, uint8_t version) const {
  for (size_t i = 0; i < _handlerCount; ++i) {
    if (_handlers[i]->supports(schema, version)) return _handlers[i];
  }
  return nullptr;
}

bool Receiver::noteRevision(Publisher& publisher, uint32_t revision) {
  const uint32_t uptime = _readUptime ? _readUptime() : 0;
  if (_clockCheck && clockIsSet()) {
    const uint32_t now = _readClock(_clockContext);
    if (publisher.newest > now && publisher.newest - now > MaxPartAheadSeconds) publisher.newest = 0;
  }
  if (uptime - publisher.newestMillis >= NewestPartMillis) publisher.newest = 0;
  if (revision > publisher.newest) {   // only a newer one starts the time again: a repeat must not
    publisher.newest = revision;
    publisher.newestMillis = uptime;
  }
  return publisher.newest - revision <= MaxPartLagSeconds;
}

Result Receiver::receive(const uint8_t* key, const uint8_t* payload, size_t size, uint32_t* verifiedRevision) {
  if (verifiedRevision) *verifiedRevision = 0;
  _current = false;
  if (size < HeaderSize + SignatureSize + 3 || size > MaxPayloadSize) return Result::Invalid;
  const size_t first = key ? publisherIndex(key) : 0;
  if (first == _publisherCount) return Result::Untrusted;
  const size_t limit = key ? first + 1 : _publisherCount;

  const size_t signedSize = size - SignatureSize;
  Part part(payload + HeaderSize, signedSize - HeaderSize, this);
  part.revision = uint32_t(payload[0]) | uint32_t(payload[1]) << 8 |
                  uint32_t(payload[2]) << 16 | uint32_t(payload[3]) << 24;
  part.index = payload[4] >> 4;
  part.total = (payload[4] & 15) + 1;
  part.schema = payload[5];
  part.version = payload[6];
  if (!part.revision || part.index >= part.total || !part.schema) return Result::Invalid;

  bool matched = false;
  size_t offset = 0;
  while (offset < part._size) {
    TargetBlock block;
    if (!readBlock(part._blocks, part._size, offset, block)) return Result::Invalid;
    matched |= matches(block);
  }
  Handler* handler = findHandler(part.schema, part.version);
  if (!verifiedRevision && !handler) return Result::Unsupported;
  if (!verifiedRevision && !matched) return Result::NoTarget;

  uint8_t message[2 + MaxPayloadSize - SignatureSize];
  message[0] = static_cast<uint8_t>(ApplicationId);
  message[1] = static_cast<uint8_t>(ApplicationId >> 8);
  memcpy(message + 2, payload, signedSize);
  size_t index = first;
  while (index < limit && !_verify(_publishers[index].key, payload + signedSize, message, signedSize + 2)) ++index;
  if (index == limit) return Result::Untrusted;

  Publisher& publisher = _publishers[index];
  part.publisher = publisher.key;
  const uint16_t bit = uint16_t(1u << part.index);

  // Result::Applied here means that the part's age is acceptable.
  Result age = Result::Applied;
  if (_clockCheck) {
    const uint32_t now = _readClock ? _readClock(_clockContext) : 0;
    if (!_readClock || now < _earliestTime) {
      if (_feedFloor && _readClock) {
        const uint32_t uptime = _readUptime ? _readUptime() : 0;
        part.provisional = true;
        age = floorAge(publisher, part.revision, uptime);
        if (age == Result::Applied && part.revision > publisher.floor) {
          publisher.floor = part.revision;
          publisher.floorMillis = uptime;
        }
      } else {
        age = Result::ClockUnset;
      }
    } else {
      // Nothing taken under the feed time floor survives the clock being set.
      for (size_t i = 0; i < _publisherCount; ++i) {
        if (_publishers[i].floor || _publishers[i].provisional) forgetFloor(_publishers[i]);
      }
      if (part.revision < now && now - part.revision > MaxPartAgeSeconds) age = Result::TooOld;
      if (part.revision > now && part.revision - now > MaxPartAheadSeconds) age = Result::TooNew;
    }
  }
  // A restored revision has no live parts. Require a newer revision to
  // restore policy after boot, rather than giving old parts fresh leases.
  // The clock plays no part here: a clock that moves back must not make old parts new.
  const bool replay = part.revision < publisher.revision ||
      (part.revision == publisher.revision &&
       (!publisher.parts || part.total != publisher.total || (publisher.parts & bit)));
  if (part.revision >= publisher.revision && (age == Result::Applied || age == Result::ClockUnset)) {
    for (size_t i = 0; i < _handlerCount; ++i) _handlers[i]->partIsCurrent();
  }
  // Only a fresh part (one that passes the replay and age checks) is reported as verified.
  // The caller exempts verified parts from feed drops and the forwarding pause,
  // so an old but correctly signed part must not earn that exemption. A repeater
  // whose clock is unset can't judge age, and still carries the feed to others.
  if (verifiedRevision && !replay && (age == Result::Applied || age == Result::ClockUnset)) {
    *verifiedRevision = part.revision;
  }
  // A lower revision than the one applied is judged by noteRevision() alone. With the check
  // off, one applied from the future would otherwise count against every part after it.
  const bool repeated = replay && part.revision == publisher.revision;
  if (!repeated && (age == Result::Applied || age == Result::ClockUnset)) _current = noteRevision(publisher, part.revision);
  if (!handler) return Result::Unsupported;
  if (!matched) return Result::NoTarget;
  if (age != Result::Applied) return age;
  if (replay) return Result::Replay;
  if (!handler->apply(part)) return Result::Rejected;
  if (part.revision != publisher.revision) publisher.parts = 0;
  publisher.revision = part.revision;
  publisher.provisional = part.provisional;
  publisher.total = part.total;
  publisher.parts |= bit;
  return Result::Applied;
}

}  // namespace noc
}  // namespace mesh
