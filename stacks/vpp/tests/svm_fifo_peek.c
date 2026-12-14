/*
 * Regression tests for svm_fifo_peek at an offset equal to the bytes in the
 * fifo, run against the built package's libsvm in a private fifo segment.
 *
 * The first case is upstream FD.io VPP d39cc2b's addition to
 * sfifo_test_fifo1 (src/plugins/unittest/svm_fifo_test.c, a plugin this
 * build does not include): peeking an empty fifo with no f->ooo_deq, and
 * then with no ooo_deq_lookup, returns SVM_FIFO_EEMPTY. The second case peeks
 * a full single-chunk fifo at offset == size with no f->ooo_deq: no chunk
 * holds that position, so without the fix svm_fifo_copy_from_chunk is handed
 * a NULL chunk.
 */

#include <stdio.h>
#include <svm/fifo_segment.h>

static int failures, checks;

#define CHECK(_cond, _fmt, _args...)                                          \
  do                                                                          \
    {                                                                         \
      checks++;                                                               \
      if (!(_cond))                                                           \
	{                                                                     \
	  failures++;                                                         \
	  printf ("    FAIL line %d: " _fmt "\n", __LINE__, ##_args);         \
	}                                                                     \
    }                                                                         \
  while (0)

static fifo_segment_t *
segment_create (fifo_segment_main_t *fsm)
{
  fifo_segment_create_args_t _a = { 0 }, *a = &_a;
  int rv;

  a->segment_type = SSVM_SEGMENT_PRIVATE;
  a->segment_name = "svm-fifo-peek";
  a->segment_size = 32 << 20;
  rv = fifo_segment_create (fsm, a);
  if (rv)
    {
      printf ("fifo_segment_create: %d\n", rv);
      exit (2);
    }
  fifo_segment_t *fs = fifo_segment_get_segment (fsm, a->new_segment_indices[0]);
  vec_free (a->new_segment_indices);
  return fs;
}

/* As fifo_prepare in svm_fifo_test.c */
static svm_fifo_t *
fifo_prepare (fifo_segment_t *fs, u32 fifo_size)
{
  svm_fifo_t *f;
  svm_fifo_chunk_t *c;

  f = fifo_segment_alloc_fifo_w_slice (fs, 0, fifo_size, FIFO_SEGMENT_RX_FIFO);
  if (!f)
    {
      printf ("fifo_segment_alloc_fifo_w_slice: no fifo of %u bytes\n", fifo_size);
      exit (2);
    }
  c = f_head_cptr (f);
  clib_memset (c->data, 0xFF, c->length);
  svm_fifo_init_ooo_lookup (f, 1 /* deq ooo */);
  return f;
}

static void
test_upstream_d39cc2b (fifo_segment_t *fs)
{
  u32 fifo_size = 1 << 20;
  u8 data[32], *data_buf = 0;
  svm_fifo_t *f;
  int rv, i;

  printf ("upstream d39cc2b: peek empty fifo with no ooo_deq\n");
  fflush (stdout);

  for (i = 0; i < sizeof (data); i++)
    data[i] = i;
  f = fifo_prepare (fs, fifo_size);
  rv = svm_fifo_enqueue (f, sizeof (data), data);
  CHECK (rv == sizeof (data), "enqueued %d expected %zu", rv, sizeof (data));

  vec_validate (data_buf, sizeof (data) - 1);
  rv = svm_fifo_peek (f, 0, sizeof (data), data_buf);
  CHECK (rv == sizeof (data) && !memcmp (data_buf, data, sizeof (data)),
	 "peeked %d expected %zu", rv, sizeof (data));

  /* Try to peek beyond the data */
  rv = svm_fifo_peek (f, svm_fifo_max_dequeue (f), vec_len (data_buf), data_buf);
  CHECK (rv == 0, "peeked %d expected 0", rv);

  /* Try to peek empty fifo with no f->ooo_deq */
  svm_fifo_dequeue_drop_all (f);
  f->ooo_deq = 0;
  rv = svm_fifo_peek (f, 0, vec_len (data_buf), data_buf);
  CHECK (rv == SVM_FIFO_EEMPTY, "peeked %d expected %d", rv, SVM_FIFO_EEMPTY);

  /* and no ooo_deq_lookup */
  f->ooo_deq = 0;
  rb_tree_free_nodes (&f->ooo_deq_lookup);
  rv = svm_fifo_peek (f, 0, vec_len (data_buf), data_buf);
  CHECK (rv == SVM_FIFO_EEMPTY, "peeked %d expected %d", rv, SVM_FIFO_EEMPTY);

  vec_free (data_buf);
  fifo_segment_free_fifo (fs, f);
}

static void
test_peek_full_fifo_at_end (fifo_segment_t *fs)
{
  u32 fifo_size = 4096;
  u8 *data = 0, buf[16];
  svm_fifo_t *f;
  int rv;

  printf ("peek full fifo at offset == size with no ooo_deq\n");
  fflush (stdout);

  f = fifo_prepare (fs, fifo_size);
  CHECK (f_head_cptr (f)->length == fifo_size && !f_head_cptr (f)->next,
	 "fifo of %u bytes is not one chunk", fifo_size);
  vec_validate_init_empty (data, fifo_size - 1, 0x5a);
  rv = svm_fifo_enqueue (f, fifo_size, data);
  CHECK (rv == fifo_size, "enqueued %d expected %u", rv, fifo_size);

  rv = svm_fifo_peek (f, 0, sizeof (buf), buf);
  CHECK (rv == sizeof (buf), "peeked %d expected %zu", rv, sizeof (buf));

  f->ooo_deq = 0;
  rv = svm_fifo_peek (f, svm_fifo_max_dequeue (f), sizeof (buf), buf);
  CHECK (rv == 0, "peeked %d expected 0", rv);

  vec_free (data);
  fifo_segment_free_fifo (fs, f);
}

int
main (void)
{
  fifo_segment_main_t _fsm = { 0 }, *fsm = &_fsm;
  fifo_segment_t *fs;

  clib_mem_init (0, 64 << 20);
  fs = segment_create (fsm);

  test_upstream_d39cc2b (fs);
  test_peek_full_fifo_at_end (fs);

  fifo_segment_delete (fsm, fs);
  printf ("%d/%d checks passed\n", checks - failures, checks);
  return failures ? 1 : 0;
}
