#pragma once

#include "native_owner.h"
#include <Poco/Net/SocketAddress.h>
#include <Poco/Net/StreamSocket.h>
#include <Poco/Net/StreamSocketImpl.h>

namespace DB
{

bool nativeNetworkEnabled();
ch_net_config nativeNetworkConfig(const Poco::Net::SocketAddress & address, int backlog);
Poco::Net::StreamSocket nativeAcceptedSocket(ch_conn * connection, const ch_conn_info & info);

}
