/* What acme.serve's lane shares with the program's other threads (lane.goose),
   since Goose's globals are a thread's own: whether the lane should stop,
   whether it has ended, and the HTTP-01 challenge that is open.

   One lock guards it all, held only to copy or compare a few hundred bytes or
   to wait on the condition, which a stop and the lane's end both signal. */
#include <stdlib.h>
#include <string.h>

#include "acme.h"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef SRWLOCK ga_lock;
typedef CONDITION_VARIABLE ga_cond;
static bool sync_init(ga_lock *l, ga_cond *c) {
    InitializeSRWLock(l);
    InitializeConditionVariable(c);
    return true;
}
static void sync_free(ga_lock *l, ga_cond *c) { (void)l; (void)c; }
static void lock(ga_lock *l) { AcquireSRWLockExclusive(l); }
static void unlock(ga_lock *l) { ReleaseSRWLockExclusive(l); }
static void wake(ga_cond *c) { WakeAllConditionVariable(c); }
static int64_t now_ms(void) { return (int64_t)GetTickCount64(); }
static void wait_ms(ga_cond *c, ga_lock *l, int64_t ms) { SleepConditionVariableSRW(c, l, (DWORD)ms, 0); }
#else
#include <pthread.h>
#include <time.h>
typedef pthread_mutex_t ga_lock;
typedef pthread_cond_t ga_cond;
static bool sync_init(ga_lock *l, ga_cond *c) {
    if (pthread_mutex_init(l, NULL) != 0) return false;
#if defined(__APPLE__)
    int r = pthread_cond_init(c, NULL);
#else
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    int r = pthread_cond_init(c, &a);
    pthread_condattr_destroy(&a);
#endif
    if (r != 0) pthread_mutex_destroy(l);
    return r == 0;
}
static void sync_free(ga_lock *l, ga_cond *c) {
    pthread_cond_destroy(c);
    pthread_mutex_destroy(l);
}
static void lock(ga_lock *l) { pthread_mutex_lock(l); }
static void unlock(ga_lock *l) { pthread_mutex_unlock(l); }
static void wake(ga_cond *c) { pthread_cond_broadcast(c); }
static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void wait_ms(ga_cond *c, ga_lock *l, int64_t ms) {
#if defined(__APPLE__)
    struct timespec t = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000 };
    pthread_cond_timedwait_relative_np(c, l, &t);
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    t.tv_sec += (time_t)(ms / 1000);
    t.tv_nsec += (long)(ms % 1000) * 1000000;
    if (t.tv_nsec >= 1000000000) {
        t.tv_sec++;
        t.tv_nsec -= 1000000000;
    }
    pthread_cond_timedwait(c, l, &t);
#endif
}
#endif

/* The longest wait of one call. */
#define MAX_WAIT 86400000

typedef struct {
    ga_lock lock;
    ga_cond cond;
    bool stopping, ended;
    /* The open challenge's key authorization, whose first token_len bytes are
       its token; token_len 0 for none. */
    size_t token_len, text_len;
    uint8_t text[320];
} ga_lane;

static ga_lane *lane_of(int64_t h) { return (ga_lane *)(intptr_t)h; }

/* A lane that runs, with no challenge open, or 0. */
int64_t ga_lane_new(void) {
    ga_lane *l = calloc(1, sizeof *l);
    if (l && !sync_init(&l->lock, &l->cond)) {
        free(l);
        l = NULL;
    }
    return (int64_t)(intptr_t)l;
}

/* Frees the lane, once no thread uses it. */
void ga_lane_free(int64_t h) {
    ga_lane *l = lane_of(h);
    if (!l) return;
    sync_free(&l->lock, &l->cond);
    free(l);
}

/* Waits until *flag is set, or for ms milliseconds, with the lock held. */
static bool wait_for(ga_lane *l, const bool *flag, int64_t ms) {
    if (ms > MAX_WAIT) ms = MAX_WAIT;
    int64_t until = now_ms() + ms;
    while (!*flag) {
        int64_t left = until - now_ms();
        if (left <= 0) break;
        wait_ms(&l->cond, &l->lock, left);
    }
    return *flag;
}

/* In the lane: whether it should stop, waiting up to ms milliseconds for it. */
bool ga_lane_wait(int64_t h, int64_t ms) {
    ga_lane *l = lane_of(h);
    lock(&l->lock);
    bool r = wait_for(l, &l->stopping, ms);
    unlock(&l->lock);
    return r;
}

/* In the lane: that it has ended, and uses nothing of the program's again. */
void ga_lane_end(int64_t h) {
    ga_lane *l = lane_of(h);
    lock(&l->lock);
    l->ended = true;
    wake(&l->cond);
    unlock(&l->lock);
}

/* Asks the lane to stop, and waits up to ms milliseconds for its end:
   whether it has ended. */
bool ga_lane_stop(int64_t h, int64_t ms) {
    ga_lane *l = lane_of(h);
    lock(&l->lock);
    l->stopping = true;
    wake(&l->cond);
    bool r = wait_for(l, &l->ended, ms);
    unlock(&l->lock);
    return r;
}

/* Opens the challenge whose key authorization is text and whose token is
   text's first token_len bytes, in place of any other: false, with none open,
   when it doesn't fit. A token_len of 0 closes the one open. */
bool ga_lane_challenge(int64_t h, ga_bytes text, int64_t token_len) {
    ga_lane *l = lane_of(h);
    bool fits = token_len > 0 && token_len < text.len && text.len <= (int64_t)sizeof l->text;
    lock(&l->lock);
    l->token_len = fits ? (size_t)token_len : 0;
    l->text_len = fits ? (size_t)text.len : 0;
    if (fits) memcpy(l->text, text.data, (size_t)text.len);
    unlock(&l->lock);
    return fits || token_len == 0;
}

/* Copies the open challenge's key authorization to out when token is exactly
   its token: its length, or 0. */
int64_t ga_lane_answer(int64_t h, ga_bytes token, ga_buffer out) {
    ga_lane *l = lane_of(h);
    if (!l || token.len <= 0) return 0;
    int64_t n = 0;
    lock(&l->lock);
    if ((size_t)token.len == l->token_len && memcmp(token.data, l->text, l->token_len) == 0 &&
        (int64_t)l->text_len <= out.len) {
        n = (int64_t)l->text_len;
        memcpy(out.data, l->text, l->text_len);
    }
    unlock(&l->lock);
    return n;
}
