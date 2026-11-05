#define _GNU_SOURCE
/* Offline regressions for mTCP send notification publication and lifetime.
 *
 * The functions under test are extracted verbatim from the engine sources by
 * send-notification.py; this file only supplies the surrounding manager,
 * queues and stubs. No EAL, NIC, TCP peer or VM is started.
 */
#include <assert.h>
#include <errno.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mtcp.h"
#include "tcp_stream.h"
#include "config.h"
#include "debug.h"
#include "tcp_in.h"
#include "tcp_out.h"
#include "fhash.h"
#include "ip_out.h"
#include "timer.h"
#include "tcp_ring_buffer.h"
#include "tcp_send_buffer.h"

#undef TRACE_API
#undef TRACE_LOOP
#undef TRACE_ERROR
#undef TRACE_DBG
#undef TRACE_STATE
#undef TRACE_ROUND
#undef TRACE_STREAM
#undef TRACE_FSTAT
#define TRACE_API(...) ((void)0)
#define TRACE_LOOP(...) ((void)0)
#define TRACE_ERROR(...) ((void)0)
#define TRACE_DBG(...) ((void)0)
#define TRACE_STATE(...) ((void)0)
#define TRACE_ROUND(...) ((void)0)
#define TRACE_STREAM(...) ((void)0)
#define TRACE_FSTAT(...) ((void)0)

struct mtcp_config CONFIG;
addr_pool_t ap[ETH_NUM];

static struct mtcp_manager manager;
static int inject;
static int freed;
static int dispatched;
static tcp_stream *subject;
static tcp_stream *earlier;
static tcp_stream *later;
static tcp_stream *publisher;

mtcp_manager_t GetMTCPManager(mctx_t ctx){(void)ctx;return &manager;}
struct tcp_send_buffer *SBInit(sb_manager_t m,uint32_t seq){
	(void)m;
	struct tcp_send_buffer *b=calloc(1,sizeof(*b));
	b->data=b->head=calloc(1,4096);b->size=4096;b->head_seq=b->init_seq=seq;
	return b;
}
static void DetachListenerStream(mtcp_manager_t m,struct tcp_listener *l,tcp_stream *s){(void)m;(void)l;(void)s;abort();}
int PipeWrite(mctx_t c,int s,const char*b,int n){(void)c;(void)s;(void)b;(void)n;abort();}

void stub_control(void*m,void*s,unsigned t) __asm__("AddtoControlList");
void stub_control(void*m,void*s,unsigned t){(void)m;(void)s;(void)t;}
void stub_ack(void*m,void*s,unsigned t,int o) __asm__("EnqueueACK");
void stub_ack(void*m,void*s,unsigned t,int o){(void)m;(void)s;(void)t;(void)o;}
void stub_remove1(void*m,void*s) __asm__("RemoveFromControlList");
void stub_remove1(void*m,void*s){(void)m;(void)s;}
void stub_remove2(void*m,void*s) __asm__("RemoveFromSendList");
void stub_remove2(void*m,void*s){(void)m;(void)s;}
void stub_remove3(void*m,void*s) __asm__("RemoveFromACKList");
void stub_remove3(void*m,void*s){(void)m;(void)s;}
void stub_remove4(void*m,void*s) __asm__("RemoveFromRTOList");
void stub_remove4(void*m,void*s){(void)m;(void)s;}
void stub_remove5(void*m,void*s) __asm__("RemoveFromTimewaitList");
void stub_remove5(void*m,void*s){(void)m;(void)s;}
void stub_remove6(void*m,void*s) __asm__("RemoveFromTimeoutList");
void stub_remove6(void*m,void*s){(void)m;(void)s;}
void stub_timewait(void*m,void*s,unsigned t) __asm__("AddtoTimewaitList");
void stub_timewait(void*m,void*s,unsigned t){(void)m;(void)s;(void)t;abort();}
void stub_hash(void*h,void*s) __asm__("StreamHTRemove");
void stub_hash(void*h,void*s){(void)h;(void)s;}
void stub_mp(void*p,void*s) __asm__("MPFreeChunk");
void stub_mp(void*p,void*s){(void)p;if(s==subject)freed++;free(s);}
void stub_sb(void*p,void*s) __asm__("SBFree");
void stub_sb(void*p,void*s){(void)p;struct tcp_send_buffer*b=s;free(b->data);free(b);}
void stub_rb(void*p,void*s) __asm__("RBFree");
void stub_rb(void*p,void*s){(void)p;free(s);}
int stub_address(void*p,void*s) __asm__("FreeAddress");
int stub_address(void*p,void*s){(void)p;(void)s;return 0;}
int stub_interface(unsigned a,void*p) __asm__("GetOutputInterface");
int stub_interface(unsigned a,void*p){(void)a;(void)p;return 0;}
void stub_error(void*m,void*s) __asm__("RaiseErrorEvent");
void stub_error(void*m,void*s){(void)m;(void)s;abort();}
void stub_close(void*m,void*s) __asm__("RaiseCloseEvent");
void stub_close(void*m,void*s){(void)m;(void)s;}
void stub_unaccepted(void*m,void*s) __asm__("DestroyUnacceptedTCPStream");
void stub_unaccepted(void*m,void*s){(void)m;(void)s;}
int stub_epoll(void*m,void*e,int q,void*s,unsigned v) __asm__("AddEpollEvent");
int stub_epoll(void*m,void*e,int q,void*s,unsigned v){(void)m;(void)e;(void)q;(void)s;(void)v;return 0;}
void stub_send(void*m,void*p) __asm__("AddtoSendList");
void stub_send(void*m,void*p){
	(void)m; tcp_stream *s=p;
	if (s->sndvar->on_send_list)
		return;
	s->sndvar->on_send_list = 1;
	/* The engine consumes sendq in FIFO order before the close pass. */
	if (s==earlier){assert(dispatched==0);dispatched=1;}
	if (s==later){assert(dispatched==1);dispatched=2;}
}

#define MIN(a,b) ((a)<(b)?(a):(b))
#include "queue.inc"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#include "put.inc"
#pragma GCC diagnostic pop
#include "copy.inc"
#include "write.inc"
#include "close.inc"
#include "closeq.inc"
#include "appcalls.inc"
#include "rst.inc"
#include "destroy.inc"

static tcp_stream *new_stream(unsigned id){
	tcp_stream*s=calloc(1,sizeof(*s));
	s->sndvar=calloc(1,sizeof(*s->sndvar));
	s->rcvvar=calloc(1,sizeof(*s->rcvvar));
	s->id=id;s->state=TCP_ST_ESTABLISHED;s->sndvar->snd_wnd=4096;
	s->on_hash_table=1;s->on_rto_idx=-1;
	pthread_spin_init(&s->sndvar->write_lock,PTHREAD_PROCESS_PRIVATE);
	pthread_spin_init(&s->rcvvar->read_lock,PTHREAD_PROCESS_PRIVATE);
	return s;
}

/* Deterministic hook: after the native sendq drain the engine retires the
 * stream from the send list, and an application write lands in that window. */
tcp_stream *StreamDequeue(stream_queue_t q){
	tcp_stream*s=NativeStreamDequeue(q);
	if(!s && q==manager.sendq && inject){
		inject=0;
		earlier->sndvar->on_sendq=1;assert(StreamEnqueue(q,earlier)==0);
		assert(mtcp_write(NULL,0,"x",1)==1);
		later->sndvar->on_sendq=1;assert(StreamEnqueue(q,later)==0);
		assert(CloseStreamSocket(NULL,0)==0);
	}
	return s;
}

static void publication(void){
	int queued;
	manager.smap[2].socktype=MTCP_SOCK_STREAM;
	manager.smap[2].opts=MTCP_NONBLOCK;
	manager.smap[2].stream=publisher;

	/* First write: the engine may or may not have retired the send list. */
	assert(mtcp_write(NULL,2,"a",1)==1);
	assert(publisher->sndvar->on_sendq);
	queued=StreamQueueIsEmpty(manager.sendq)?0:1;
	assert(queued==1);

	/* Engine consumes the queue entry and dispatches the stream. */
	tcp_stream *gone=StreamDequeue(manager.sendq);
	assert(gone==publisher);
	__atomic_store_n(&publisher->sndvar->on_sendq,FALSE,__ATOMIC_RELEASE);
	publisher->sndvar->on_send_list=1;

	/* A write made while the stream still sits on the send list must publish
	 * its own notification: the engine retires that list silently. */
	if (mtcp_write(NULL,2,"b",1)!=1 || !publisher->sndvar->on_sendq){
		puts("STRANDED write retired with the send list");
		exit(23);
	}
	publisher->sndvar->on_send_list=0;
	assert(!StreamQueueIsEmpty(manager.sendq));
	assert(StreamDequeue(manager.sendq)==publisher);
	__atomic_store_n(&publisher->sndvar->on_sendq,FALSE,__ATOMIC_RELEASE);
	puts("PASS write after send-list retirement stays published");
}

static void lifetime(void){
	/* The engine has retired the old send-list entry before the late write. */
	manager.smap[0].socktype=MTCP_SOCK_STREAM;
	manager.smap[0].opts=MTCP_NONBLOCK;
	manager.smap[0].stream=subject;

	inject=1;
	HandleApplicationCalls(&manager,1);
	assert(subject->state==TCP_ST_FIN_WAIT_1 && !subject->sndvar->on_sendq && subject->closed);
	assert(subject->sndvar->on_send_list && subject->control_list_waiting);
	assert(subject->sndvar->fss==118 && dispatched==1);
	assert(subject->sndvar->sndbuf->len==18 && subject->sndvar->sndbuf->data[17]=='x');
	/* Exercise the independent destruction guard with a queued notification.
	 * The close pass consumed the original late publication above. */
	__atomic_store_n(&subject->sndvar->on_sendq,1,__ATOMIC_RELEASE);
	assert(StreamEnqueue(manager.sendq,subject)==0);
	assert(ProcessRST(&manager,subject,0)==1);
	assert(freed==1);
	HandleApplicationCalls(&manager,2);
	assert(StreamQueueIsEmpty(manager.sendq));
	assert(!earlier->sndvar->on_sendq && !later->sndvar->on_sendq);
	assert(dispatched==2);
	puts("PASS late close publication is dispatched before FIN; RST drains pending notifications");
}

#define QUEUE_ITEMS 50000
static tcp_stream *queue_items;

static void *queue_producer(void *unused){
	(void)unused;
	for(unsigned i=0;i<QUEUE_ITEMS;i++){
		queue_items[i].id=i;
		while(StreamEnqueue(manager.sendq,&queue_items[i])<0)
			sched_yield();
	}
	return NULL;
}

static void queue_concurrency(void){
	pthread_t thread;
	queue_items=calloc(QUEUE_ITEMS,sizeof(*queue_items));
	assert(queue_items);
	assert(pthread_create(&thread,NULL,queue_producer,NULL)==0);
	for(unsigned i=0;i<QUEUE_ITEMS;i++){
		tcp_stream *s;
		while(!(s=StreamDequeue(manager.sendq)))
			sched_yield();
		assert(s==&queue_items[i] && s->id==i);
	}
	assert(pthread_join(thread,NULL)==0);
	assert(StreamQueueIsEmpty(manager.sendq));
	free(queue_items);
	puts("PASS concurrent queue publication preserves entries and FIFO");
}

int main(int argc,char **argv){
	CONFIG.max_concurrency=16;
	manager.ctx=calloc(1,sizeof(*manager.ctx));
	manager.ctx->mtcp_manager=&manager;
	pthread_mutex_init(&manager.ctx->flow_pool_lock,NULL);
	manager.smap=calloc(4,sizeof(*manager.smap));
	manager.sendq=CreateStreamQueue(16);
	manager.closeq=CreateStreamQueue(16);
	manager.ackq=CreateStreamQueue(16);
	manager.resetq=CreateStreamQueue(16);
	manager.destroyq=CreateStreamQueue(16);
	manager.connectq=CreateStreamQueue(16);
	manager.closeq_int=CreateInternalStreamQueue(16);
	manager.resetq_int=CreateInternalStreamQueue(16);
	subject=new_stream(1);earlier=new_stream(2);later=new_stream(3);publisher=new_stream(4);
	subject->sndvar->sndbuf=SBInit(NULL,100);
	subject->sndvar->sndbuf->len=17;
	subject->sndvar->sndbuf->tail_off=17;
	manager.flow_cnt=4;
	if(argc<2 || !strcmp(argv[1],"publication"))
		publication();
	if(argc<2 || !strcmp(argv[1],"lifetime"))
		lifetime();
	if(argc<2 || !strcmp(argv[1],"queue-concurrency"))
		queue_concurrency();
	return 0;
}
