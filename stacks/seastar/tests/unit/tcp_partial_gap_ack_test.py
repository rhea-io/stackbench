#!/usr/bin/env python3
"""Exercise TCP receive and ACK decisions with deterministic packet/timer stubs.

The production function bodies are extracted below. This checks ACK policy,
byte delivery and timer cancellation, not complete TCP scheduling or wire I/O.
"""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

SEASTAR = Path(__file__).resolve().parents[2]


def body(source, signature):
    start = source.index("{", source.index(signature))
    end, depth = start + 1, 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


TEMPLATE = r'''
#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <map>
#include <string>
#include <vector>
using namespace std::chrono_literals;
struct packet {
 std::string bytes;
 explicit packet(size_t n=0,char c='x'):bytes(n,c){}
 unsigned len() const {return bytes.size();}
 void trim_front(unsigned n){assert(n<=bytes.size());bytes.erase(0,n);}
};
struct timer {
 bool pending=false;int cancels=0;std::chrono::milliseconds duration{0};
 bool armed() const{return pending;}
 void arm(std::chrono::milliseconds d){pending=true;duration=d;}
 void cancel(){pending=false;++cancels;}
};
struct fixture {
 static constexpr unsigned M=1460;
 struct segment {packet data;};
 struct receive_state {
  unsigned next=10000,mss=M,window=1000000,data_size=0;
  std::vector<packet> data;
  struct {std::map<unsigned,segment> map;} out_of_order;
 } _rcv;
 unsigned _nr_full_seg_received=0;timer _delayed_ack;std::vector<unsigned> acks;int notifications=0;
 unsigned get_modified_receive_window_size() const{return 1000000;}
 void signal_data_received(){++notifications;}
 bool can_send() const{return true;}
 void output(){acks.push_back(_rcv.next);}
 void clear_delayed_ack() CLEAR_BODY
 bool merge_out_of_order() MERGE_BODY
 bool should_send_ack(uint16_t seg_len) SHOULD_BODY
 void receive_in_order(packet p) {
  const unsigned seg_len=p.len();bool do_output=false,do_output_data=false;
  if(p.len()) RECEIVE_BODY
  OUTPUT_BLOCK
 }
 void advance_200ms(){if(_delayed_ack.armed()){_delayed_ack.pending=false;_nr_full_seg_received=0;output();}}
 std::string delivered() const{std::string out;for(auto& p:_rcv.data)out+=p.bytes;return out;}
};
int main(){
 using F=fixture;constexpr auto M=F::M;
 // With no gap, preserve the usual delayed ACK and every-second-MSS policy.
 { F t;auto N=t._rcv.next;t.receive_in_order(packet(M,'a'));
   assert(t.acks.empty()&&t._delayed_ack.armed()&&t._delayed_ack.duration==200ms);
   t.receive_in_order(packet(M,'b'));assert(t.acks.size()==1&&t.acks.back()==N+2*M&&!t._delayed_ack.armed());
   assert(t.delivered()==std::string(M,'a')+std::string(M,'b')); }
 // A normal delayed ACK still fires when its timer expires.
 { F t;auto N=t._rcv.next;t.receive_in_order(packet(M,'a'));t.advance_200ms();
   assert(t.acks.size()==1&&t.acks.back()==N+M&&!t._delayed_ack.armed()); }
 // A sequence of partial fills must ACK promptly, then deliver the buffered tail once.
 { F t;auto N=t._rcv.next;t._rcv.out_of_order.map.emplace(N+3*M,packet(M,'d'));
   t.receive_in_order(packet(M,'a'));
   if(t.acks.size()!=1||t._delayed_ack.armed()){std::cerr<<"REGRESSION: partial gap fill delayed its ACK\n";return 10;}
   assert(t.acks.back()==N+M&&t._rcv.out_of_order.map.size()==1&&t._rcv.data_size==M);
   t.receive_in_order(packet(M,'b'));assert(t.acks.size()==2&&t.acks.back()==N+2*M&&!t._delayed_ack.armed());
   assert(t._rcv.out_of_order.map.size()==1&&t._rcv.out_of_order.map.begin()->second.data.bytes==std::string(M,'d'));
   t.receive_in_order(packet(M,'c'));assert(t.acks.size()==3&&t.acks.back()==N+4*M&&t._rcv.out_of_order.map.empty());
   assert(t._rcv.data_size==4*M&&t.delivered()==std::string(M,'a')+std::string(M,'b')+std::string(M,'c')+std::string(M,'d')); }
 // Overlap trims only already delivered bytes.
 { F t;auto N=t._rcv.next;t._rcv.out_of_order.map.emplace(N+M,packet(2*M,'c'));
   t.receive_in_order(packet(2*M,'a'));assert(t.acks.size()==1&&t.acks.back()==N+3*M&&t._rcv.out_of_order.map.empty());
   assert(t._rcv.data_size==3*M&&t.delivered()==std::string(2*M,'a')+std::string(M,'c')); }
 // Incoming data can fully cover a buffered fragment without appending it.
 { F t;auto N=t._rcv.next;t._rcv.out_of_order.map.emplace(N+M,packet(M,'a'));
   t.receive_in_order(packet(2*M,'a'));assert(t.acks.size()==1&&t.acks.back()==N+2*M&&t._rcv.out_of_order.map.empty());
   assert(t._rcv.data_size==2*M&&t.delivered()==std::string(2*M,'a')); }
 // Immediate recovery ACKs cancel a timer armed by preceding in-order data.
 { F t;auto N=t._rcv.next;t.receive_in_order(packet(100,'a'));assert(t._delayed_ack.armed()&&t.acks.empty());
   t._rcv.out_of_order.map.emplace(N+100+3*M,packet(M,'d'));t.receive_in_order(packet(M,'b'));
   assert(t.acks.size()==1&&t.acks.back()==N+100+M&&!t._delayed_ack.armed());
   t.advance_200ms();assert(t.acks.size()==1); }
 // Existing empty out-of-order entries do not duplicate delivered bytes.
 { F t;auto N=t._rcv.next;t._rcv.out_of_order.map.emplace(N+3*M,packet{});t.receive_in_order(packet(M,'a'));
   assert(t.acks.size()==1&&t.acks.back()==N+M&&t._rcv.data_size==M); }
 std::cout<<"PASS: normal delayed ACK, partial/full/overlap gap recovery, exact byte delivery, pending timer cancellation, empty OOO entry\n";
}
'''


def code(source):
    pos = source.index("void tcp<InetTraits>::tcb::input_handle_other_state(")
    receive = body(source[source.index("// 4.7 seventh", pos):], "if (p.len())")
    output_condition = "if (do_output || (do_output_data && can_send()))"
    output = body(source[pos:], output_condition)
    result = TEMPLATE.replace(
        "CLEAR_BODY", body(source, "void tcp<InetTraits>::tcb::clear_delayed_ack()"))
    result = result.replace(
        "MERGE_BODY", body(source, "bool tcp<InetTraits>::tcb::merge_out_of_order()"))
    result = result.replace(
        "SHOULD_BODY", body(source, "bool tcp<InetTraits>::tcb::should_send_ack("))
    return result.replace("RECEIVE_BODY", receive).replace(
        "OUTPUT_BLOCK", output_condition + " " + output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--header", type=Path,
                        default=SEASTAR / "include/seastar/net/tcp.hh")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="partial-gap-ack-test-") as temp:
        cpp, exe = Path(temp) / "receive.cc", Path(temp) / "receive"
        cpp.write_text(code(args.header.read_text()))
        compiler = shlex.split(os.environ.get("CXX", "g++"))
        subprocess.run(compiler + ["-std=c++20", "-O2", "-Wall", "-Wextra", "-Werror",
                                   str(cpp), "-o", str(exe)], check=True)
        subprocess.run([str(exe)], check=True)


if __name__ == "__main__":
    main()
