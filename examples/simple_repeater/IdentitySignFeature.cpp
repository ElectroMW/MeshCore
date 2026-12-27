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

  // `usb` is set only for a command typed at the USB serial port, and `client` only for a command
  // over the mesh. A fleet job, a script and the Ethernet console have neither, so they're refused.
  bool handleCommand(uint32_t, char* command, char* reply, const ClientInfo* client, Stream* usb) override {
    return identitySignCommand(command, reply, usb != NULL, client, _mesh->adminPasswordIsDefault(), _mesh->getSelfId());
  }
};

RepeaterFeature& identitySignFeature() {
  static IdentitySignFeature feature;
  return feature;
}
