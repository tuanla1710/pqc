#define _GNU_SOURCE

#include "pqc_endpoint.h"
#include "pqc_stream.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/socket.h>

/*
 * Phase 4 on this machine. The two endpoints are the linked images.
 * The wire this machine actually has is a socket pair carrying the
 * same 0xA5 frames as the host stream. The stack watermark is a
 * painted thread stack around one in-process handshake, so the
 * measured depth is the protocol and PQClean frames, not the sockets.
 */

#define PQC_MEASURE_STACK (512u * 1024u)
#define PQC_PAINT_GAP 512u
#define PQC_PAINT 0xCCu
#define PQC_INPROC_N 30u
#define PQC_WIRE_N 20u

static uint8_t measure_stack[PQC_MEASURE_STACK] __attribute__((aligned(4096)));

static pqc_identity *g_identity;
static uint8_t g_pub[PQC_DSA_PUB_LEN];
static size_t g_pub_len;

static pqc_point_a g_point_a;
static pqc_point_b g_point_b;
static pqc_channel g_channel;
static pqc_work g_work_a;
static pqc_work g_work_b;
static pqc_pipe g_pipe_a;
static pqc_pipe g_pipe_b;

static const uint8_t g_sensor[] = "temp=23.5C";
static const uint8_t g_ack[] = "ack";

static uint64_t mono_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void session_reset(void)
{
    pqc_point_a_reset(&g_point_a);
    pqc_point_b_reset(&g_point_b);
    pqc_point_a_init(&g_point_a, g_pub, g_pub_len);
    pqc_point_b_init(&g_point_b, g_identity);
    pqc_channel_init(&g_channel);
}

static int handshake_until_data(uint64_t *elapsed_ns)
{
    uint8_t got[32];
    size_t got_len = 0;
    uint64_t t0;
    uint64_t t1;
    int rc;

    session_reset();
    t0 = mono_ns();
    rc = pqc_point_a_send_hello(&g_point_a, &g_channel.a_to_b);
    if (rc == PQC_OK) {
        rc = pqc_point_b_on_hello(&g_point_b, &g_channel.a_to_b,
                                  &g_channel.b_to_a, &g_work_b);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_a_on_offer(&g_point_a, &g_channel.b_to_a,
                                  &g_channel.a_to_b, &g_work_a);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_on_accept(&g_point_b, &g_channel.a_to_b, &g_work_b);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_a_send_data(&g_point_a, &g_channel.a_to_b, &g_work_a,
                                   g_sensor, sizeof(g_sensor) - 1u);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b,
                                   got, sizeof(got), &got_len);
    }
    t1 = mono_ns();
    if (rc == PQC_OK &&
        (got_len != sizeof(g_sensor) - 1u || memcmp(got, g_sensor, got_len) != 0)) {
        rc = PQC_ERR_CRYPTO;
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_send_data(&g_point_b, &g_channel.b_to_a, &g_work_b,
                                   g_ack, sizeof(g_ack) - 1u);
    }
    got_len = 0;
    if (rc == PQC_OK) {
        rc = pqc_point_a_recv_data(&g_point_a, &g_channel.b_to_a,
                                   got, sizeof(got), &got_len);
    }
    if (rc == PQC_OK &&
        (got_len != sizeof(g_ack) - 1u || memcmp(got, g_ack, got_len) != 0)) {
        rc = PQC_ERR_CRYPTO;
    }
    pqc_cleanse(got, sizeof(got));
    if (elapsed_ns != NULL && t1 >= t0) {
        *elapsed_ns = t1 - t0;
    }
    return rc;
}

struct stack_result {
    int rc;
    size_t used;
    int hit_floor;
};

/*
 * Same live locals as point_b's run_session. The pointers are passed
 * into the handshake, so the frame stays under the signature.
 */
static int __attribute__((noinline)) session_frame(void)
{
    pqc_point_a point_a;
    pqc_point_b point_b;
    pqc_pipe rx;
    pqc_pipe tx;
    pqc_work work;
    uint8_t got[PQC_MAX_PLAIN];
    size_t got_len = 0;
    int rc;

    memset(&point_b, 0, sizeof(point_b));
    memset(&rx, 0, sizeof(rx));
    memset(&tx, 0, sizeof(tx));
    rc = pqc_point_b_init(&point_b, g_identity);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_point_a_init(&point_a, g_pub, g_pub_len);
    if (rc != PQC_OK) {
        pqc_point_b_reset(&point_b);
        return rc;
    }

    rc = pqc_point_a_send_hello(&point_a, &tx);
    if (rc == PQC_OK) {
        memcpy(rx.buf, tx.buf, tx.len);
        rx.len = tx.len;
        tx.len = 0;
        rc = pqc_point_b_on_hello(&point_b, &rx, &tx, &work);
    }
    if (rc == PQC_OK) {
        memcpy(rx.buf, tx.buf, tx.len);
        rx.len = tx.len;
        tx.len = 0;
        rc = pqc_point_a_on_offer(&point_a, &rx, &tx, &work);
    }
    if (rc == PQC_OK) {
        memcpy(rx.buf, tx.buf, tx.len);
        rx.len = tx.len;
        tx.len = 0;
        rc = pqc_point_b_on_accept(&point_b, &rx, &work);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_a_send_data(&point_a, &tx, &work, g_sensor, sizeof(g_sensor) - 1u);
    }
    if (rc == PQC_OK) {
        memcpy(rx.buf, tx.buf, tx.len);
        rx.len = tx.len;
        tx.len = 0;
        rc = pqc_point_b_recv_data(&point_b, &rx, got, sizeof(got), &got_len);
    }
    if (rc == PQC_OK &&
        (got_len != sizeof(g_sensor) - 1u || memcmp(got, g_sensor, got_len) != 0)) {
        rc = PQC_ERR_CRYPTO;
    }
    pqc_point_a_reset(&point_a);
    pqc_point_b_reset(&point_b);
    pqc_cleanse(&work, sizeof(work));
    pqc_cleanse(got, sizeof(got));
    return rc;
}

static void *stack_thread(void *arg)
{
    struct stack_result *out = arg;
    pthread_attr_t attr;
    void *base = NULL;
    size_t stack_size = 0;
    uint8_t marker;
    uint8_t *lo;
    uint8_t *hi;
    size_t paintable;
    size_t i;
    volatile uint8_t *paint;

    out->rc = PQC_ERR_CRYPTO;
    out->used = 0;
    out->hit_floor = 1;

    if (pthread_getattr_np(pthread_self(), &attr) != 0) {
        return NULL;
    }
    if (pthread_attr_getstack(&attr, &base, &stack_size) != 0) {
        pthread_attr_destroy(&attr);
        return NULL;
    }
    pthread_attr_destroy(&attr);

    lo = base;
    hi = &marker;
    if (hi < lo + PQC_PAINT_GAP + 4096u || (size_t)(hi - lo) > stack_size) {
        return NULL;
    }
    paintable = (size_t)(hi - lo) - PQC_PAINT_GAP;
    paint = lo;
    for (i = 0; i < paintable; i++) {
        paint[i] = PQC_PAINT;
    }

    out->rc = session_frame();

    for (i = 0; i < paintable; i++) {
        if (paint[i] != PQC_PAINT) {
            break;
        }
    }
    out->hit_floor = (i == 0) ? 1 : 0;
    out->used = (size_t)((lo + stack_size) - (lo + i));
    return NULL;
}

struct wire_args {
    int fd;
    int rc;
    uint64_t hello_ns;
    uint64_t open_ns;
};

static int send_pipe(int fd, pqc_pipe *pipe)
{
    int rc = pqc_stream_send(fd, pipe);

    pipe->len = 0;
    return rc;
}

static void *wire_b(void *arg)
{
    struct wire_args *side = arg;
    uint8_t got[32];
    size_t got_len = 0;

    side->rc = pqc_stream_recv(side->fd, &g_pipe_b, PQC_IO_TIMEOUT_MS);
    if (side->rc == PQC_OK) {
        side->rc = pqc_point_b_on_hello(&g_point_b, &g_pipe_b, &g_pipe_b, &g_work_b);
    }
    if (side->rc == PQC_OK) {
        side->rc = send_pipe(side->fd, &g_pipe_b);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_stream_recv(side->fd, &g_pipe_b, PQC_IO_TIMEOUT_MS);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_point_b_on_accept(&g_point_b, &g_pipe_b, &g_work_b);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_stream_recv(side->fd, &g_pipe_b, PQC_IO_TIMEOUT_MS);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_point_b_recv_data(&g_point_b, &g_pipe_b, got, sizeof(got), &got_len);
    }
    side->open_ns = mono_ns();
    if (side->rc == PQC_OK &&
        (got_len != sizeof(g_sensor) - 1u || memcmp(got, g_sensor, got_len) != 0)) {
        side->rc = PQC_ERR_CRYPTO;
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_point_b_send_data(&g_point_b, &g_pipe_b, &g_work_b,
                                         g_ack, sizeof(g_ack) - 1u);
    }
    if (side->rc == PQC_OK) {
        side->rc = send_pipe(side->fd, &g_pipe_b);
    }
    pqc_cleanse(got, sizeof(got));
    return NULL;
}

static void *wire_a(void *arg)
{
    struct wire_args *side = arg;
    uint8_t got[32];
    size_t got_len = 0;

    side->hello_ns = mono_ns();
    side->rc = pqc_point_a_send_hello(&g_point_a, &g_pipe_a);
    if (side->rc == PQC_OK) {
        side->rc = send_pipe(side->fd, &g_pipe_a);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_stream_recv(side->fd, &g_pipe_a, PQC_IO_TIMEOUT_MS);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_point_a_on_offer(&g_point_a, &g_pipe_a, &g_pipe_a, &g_work_a);
    }
    if (side->rc == PQC_OK) {
        side->rc = send_pipe(side->fd, &g_pipe_a);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_point_a_send_data(&g_point_a, &g_pipe_a, &g_work_a,
                                         g_sensor, sizeof(g_sensor) - 1u);
    }
    if (side->rc == PQC_OK) {
        side->rc = send_pipe(side->fd, &g_pipe_a);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_stream_recv(side->fd, &g_pipe_a, PQC_IO_TIMEOUT_MS);
    }
    if (side->rc == PQC_OK) {
        side->rc = pqc_point_a_recv_data(&g_point_a, &g_pipe_a, got, sizeof(got), &got_len);
    }
    if (side->rc == PQC_OK &&
        (got_len != sizeof(g_ack) - 1u || memcmp(got, g_ack, got_len) != 0)) {
        side->rc = PQC_ERR_CRYPTO;
    }
    pqc_cleanse(got, sizeof(got));
    return NULL;
}

static int one_wire(uint64_t *elapsed_ns)
{
    int fds[2];
    pthread_t thread_a;
    pthread_t thread_b;
    struct wire_args side_a;
    struct wire_args side_b;
    int rc;

    session_reset();
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
        return PQC_ERR_CHANNEL;
    }
    memset(&side_a, 0, sizeof(side_a));
    memset(&side_b, 0, sizeof(side_b));
    side_a.fd = fds[0];
    side_b.fd = fds[1];
    side_a.rc = PQC_ERR_CHANNEL;
    side_b.rc = PQC_ERR_CHANNEL;

    if (pthread_create(&thread_b, NULL, wire_b, &side_b) != 0) {
        close(fds[0]);
        close(fds[1]);
        return PQC_ERR_CHANNEL;
    }
    if (pthread_create(&thread_a, NULL, wire_a, &side_a) != 0) {
        close(fds[0]);
        pthread_join(thread_b, NULL);
        close(fds[1]);
        return PQC_ERR_CHANNEL;
    }
    pthread_join(thread_a, NULL);
    pthread_join(thread_b, NULL);
    close(fds[0]);
    close(fds[1]);

    if (side_a.rc != PQC_OK) {
        return side_a.rc;
    }
    if (side_b.rc != PQC_OK) {
        return side_b.rc;
    }
    if (side_b.open_ns < side_a.hello_ns) {
        return PQC_ERR_CRYPTO;
    }
    *elapsed_ns = side_b.open_ns - side_a.hello_ns;
    rc = PQC_OK;
    return rc;
}

static void report_samples(const char *name, const uint64_t *samples, size_t n)
{
    uint64_t min = samples[0];
    uint64_t max = samples[0];
    uint64_t sum = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        if (samples[i] < min) {
            min = samples[i];
        }
        if (samples[i] > max) {
            max = samples[i];
        }
        sum += samples[i];
    }
    printf("%s samples %zu\n", name, n);
    printf("%s min_us %llu\n", name, (unsigned long long)(min / 1000u));
    printf("%s mean_us %llu\n", name, (unsigned long long)((sum / n) / 1000u));
    printf("%s max_us %llu\n", name, (unsigned long long)(max / 1000u));
}

int main(void)
{
    pthread_attr_t attr;
    pthread_t thread;
    struct stack_result stack;
    uint64_t inproc[PQC_INPROC_N];
    uint64_t wire[PQC_WIRE_N];
    size_t i;
    int rc;

    g_pub_len = sizeof(g_pub);
    rc = pqc_identity_generate(&g_identity);
    if (rc != PQC_OK) {
        fprintf(stderr, "identity %d\n", rc);
        return EXIT_FAILURE;
    }
    rc = pqc_identity_export_pub(g_identity, g_pub, &g_pub_len);
    if (rc != PQC_OK) {
        fprintf(stderr, "export %d\n", rc);
        return EXIT_FAILURE;
    }

    rc = handshake_until_data(NULL);
    if (rc != PQC_OK) {
        fprintf(stderr, "warmup handshake %d\n", rc);
        return EXIT_FAILURE;
    }
    printf("inproc payload temp=23.5C ack ok\n");

    for (i = 0; i < PQC_INPROC_N; i++) {
        rc = handshake_until_data(&inproc[i]);
        if (rc != PQC_OK) {
            fprintf(stderr, "inproc sample %zu failed %d\n", i, rc);
            return EXIT_FAILURE;
        }
    }
    report_samples("inproc", inproc, PQC_INPROC_N);

    memset(&stack, 0, sizeof(stack));
    if (pthread_attr_init(&attr) != 0 ||
        pthread_attr_setstack(&attr, measure_stack, sizeof(measure_stack)) != 0 ||
        pthread_create(&thread, &attr, stack_thread, &stack) != 0) {
        fprintf(stderr, "stack thread failed\n");
        return EXIT_FAILURE;
    }
    pthread_attr_destroy(&attr);
    pthread_join(thread, NULL);
    if (stack.rc != PQC_OK || stack.hit_floor) {
        fprintf(stderr, "stack watermark failed rc %d floor %d\n", stack.rc, stack.hit_floor);
        return EXIT_FAILURE;
    }
    printf("stack_high_water_bytes %zu\n", stack.used);
    printf("stack_region_bytes %u\n", PQC_MEASURE_STACK);

    for (i = 0; i < PQC_WIRE_N; i++) {
        rc = one_wire(&wire[i]);
        if (rc != PQC_OK) {
            fprintf(stderr, "wire sample %zu failed %d\n", i, rc);
            return EXIT_FAILURE;
        }
    }
    printf("wire payload temp=23.5C ack ok\n");
    report_samples("wire", wire, PQC_WIRE_N);

    pqc_point_b_reset(&g_point_b);
    pqc_point_a_reset(&g_point_a);
    pqc_identity_free(g_identity);
    pqc_cleanse(g_pub, sizeof(g_pub));
    return EXIT_SUCCESS;
}
