// IdentitySignFeature.cpp: connects `identity sign` (IdentitySign.h) to the repeater.

#include "IdentitySign.h"

#ifndef IDENTITY_SIGN_HOST_HEADER
  #define IDENTITY_SIGN_HOST_HEADER "MyMesh.h"
#endif
#include IDENTITY_SIGN_HOST_HEADER

class IdentitySignFeature : public RepeaterFeature {
  MyMesh* _mesh = NULL;

public:
  void setup(MyMesh& mesh, ForkConfig&) override { _mesh = &mesh; }

  // `usb` is set only for a command typed at the USB serial port, and `client` only for a remote
  // admin. A fleet job and the Ethernet console have neither.
  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo* client, Stream* usb) override {
    return identitySignCommand(command, reply, identitySignAllowed(usb != NULL, client != NULL), _mesh->getSelfId());
  }
};

RepeaterFeature& identitySignFeature() {
  static IdentitySignFeature feature;
  return feature;
}
