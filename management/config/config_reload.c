/* ===========================================================================
 * QuantaVirt Hypervisor - Configuration Hot-Reload
 * File: management/config/config_reload.c
 * Copyright (c) 2024 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
 * ===========================================================================
 *
 * Watches a configuration file for changes and invokes registered callbacks
 * when the file is modified. Uses inotify on Linux for efficient filesystem
 * event monitoring. Falls back to polling on platforms without inotify.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <time.h>

#ifdef __linux__
#include <sys/inotify.h>
#include <poll.h>
#endif

/* ===========================================================================
 * Constants
 * ===========================================================================
 */

#define CONFIG_RELOAD_MAX_CALLBACKS     16
#define CONFIG_RELOAD_PATH_MAX          1024
#define CONFIG_RELOAD_POLL_INTERVAL_MS  2000    /* Fallback poll interval */
#define CONFIG_RELOAD_DEBOUNCE_MS       500     /* Debounce rapid changes */

/* Inotify event buffer size */
#define INOTIFY_BUF_SIZE    (10 * (sizeof(struct inotify_event) + 256))

/* ===========================================================================
 * Types
 * ===========================================================================
 */

/* Callback invoked when config file changes.
 * path: the file that changed
 * ctx: user-provided context
 * Returns 0 on success, negative errno on failure. */
typedef int (*config_reload_fn)(const char *path, void *ctx);

typedef struct {
    config_reload_fn    callback;
    void               *ctx;
    char                name[64];   /* Descriptive name for logging */
    int                 active;
} config_reload_callback_t;

typedef struct {
    int                     initialized;
    char                    config_path[CONFIG_RELOAD_PATH_MAX];
    config_reload_callback_t callbacks[CONFIG_RELOAD_MAX_CALLBACKS];
    int                     callback_count;
    pthread_t               watch_thread;
    int                     running;
    pthread_mutex_t         lock;
    uint64_t                reload_count;
    uint64_t                error_count;
    time_t                  last_reload_time;
#ifdef __linux__
    int                     inotify_fd;
    int                     watch_fd;
#endif
    time_t                  last_mtime;     /* For poll-based fallback */
} config_reload_state_t;

/* ===========================================================================
 * Global State
 * ===========================================================================
 */

static config_reload_state_t *g_reload = NULL;

/* ===========================================================================
 * Internal — Notify Callbacks
 * ===========================================================================
 */

static void config_reload_notify(config_reload_state_t *state)
{
    int i;

    pthread_mutex_lock(&state->lock);
    state->reload_count++;
    state->last_reload_time = time(NULL);

    printf("[CONFIG] Configuration changed: %s (reload #%lu)\n",
           state->config_path, (unsigned long)state->reload_count);

    for (i = 0; i < state->callback_count; i++) {
        if (!state->callbacks[i].active) {
            continue;
        }

        int ret = state->callbacks[i].callback(state->config_path,
                                                state->callbacks[i].ctx);
        if (ret < 0) {
            printf("[CONFIG] Callback '%s' failed: %d\n",
                   state->callbacks[i].name, ret);
            state->error_count++;
        } else {
            printf("[CONFIG] Callback '%s' applied successfully\n",
                   state->callbacks[i].name);
        }
    }

    pthread_mutex_unlock(&state->lock);
}

/* ===========================================================================
 * Internal — Watch Thread
 * ===========================================================================
 */

#ifdef __linux__
static void *config_watch_thread_inotify(void *arg)
{
    config_reload_state_t *state = (config_reload_state_t *)arg;
    uint8_t event_buf[INOTIFY_BUF_SIZE];
    struct pollfd pfd;
    struct timespec last_event = {0, 0};

    pfd.fd = state->inotify_fd;
    pfd.events = POLLIN;

    printf("[CONFIG] Watching %s for changes (inotify)\n", state->config_path);

    while (state->running) {
        int ret = poll(&pfd, 1, CONFIG_RELOAD_POLL_INTERVAL_MS);
        if (ret < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ret == 0) {
            continue;   /* Timeout — check running flag */
        }

        if (pfd.revents & POLLIN) {
            int len = (int)read(state->inotify_fd, event_buf,
                               sizeof(event_buf));
            if (len <= 0) {
                continue;
            }

            /* Debounce: only reload if enough time has passed */
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);

            long elapsed_ms = (now.tv_sec - last_event.tv_sec) * 1000 +
                              (now.tv_nsec - last_event.tv_nsec) / 1000000;

            if (elapsed_ms >= CONFIG_RELOAD_DEBOUNCE_MS) {
                last_event = now;
                config_reload_notify(state);
            }

            /* Process inotify events to consume them.
             * If the file was moved/deleted and recreated, re-add the watch. */
            int offset = 0;
            while (offset < len) {
                struct inotify_event *event =
                    (struct inotify_event *)(event_buf + offset);

                if (event->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
                    /* File was replaced — re-add watch */
                    usleep(100000);     /* Wait for new file to appear */
                    inotify_rm_watch(state->inotify_fd, state->watch_fd);
                    state->watch_fd = inotify_add_watch(
                        state->inotify_fd, state->config_path,
                        IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE_SELF |
                        IN_MOVE_SELF);
                }

                offset += (int)(sizeof(struct inotify_event) + event->len);
            }
        }
    }

    return NULL;
}
#endif

static void *config_watch_thread_poll(void *arg)
{
    config_reload_state_t *state = (config_reload_state_t *)arg;

    printf("[CONFIG] Watching %s for changes (polling)\n", state->config_path);

    while (state->running) {
        struct stat st;
        if (stat(state->config_path, &st) == 0) {
            if (st.st_mtime != state->last_mtime) {
                state->last_mtime = st.st_mtime;
                config_reload_notify(state);
            }
        }

        /* Sleep in 100ms increments so we can check running flag */
        for (int i = 0; i < CONFIG_RELOAD_POLL_INTERVAL_MS / 100; i++) {
            if (!state->running) break;
            usleep(100000);
        }
    }

    return NULL;
}

/* ===========================================================================
 * Public API
 * ===========================================================================
 */

int config_reload_init(const char *config_path)
{
    struct stat st;

    if (g_reload) {
        return -EINVAL;
    }

    if (!config_path || config_path[0] == '\0') {
        return -EINVAL;
    }

    g_reload = calloc(1, sizeof(config_reload_state_t));
    if (!g_reload) {
        return -ENOMEM;
    }

    strncpy(g_reload->config_path, config_path,
            CONFIG_RELOAD_PATH_MAX - 1);

    if (pthread_mutex_init(&g_reload->lock, NULL) != 0) {
        free(g_reload);
        g_reload = NULL;
        return -ENOMEM;
    }

    /* Record initial mtime */
    if (stat(config_path, &st) == 0) {
        g_reload->last_mtime = st.st_mtime;
    }

#ifdef __linux__
    g_reload->inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (g_reload->inotify_fd >= 0) {
        g_reload->watch_fd = inotify_add_watch(
            g_reload->inotify_fd, config_path,
            IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE_SELF | IN_MOVE_SELF);
        if (g_reload->watch_fd < 0) {
            close(g_reload->inotify_fd);
            g_reload->inotify_fd = -1;
        }
    }
#endif

    g_reload->initialized = 1;
    printf("[CONFIG] Config reload initialized for %s\n", config_path);
    return 0;
}

int config_reload_register(const char *name, config_reload_fn callback,
                           void *ctx)
{
    config_reload_callback_t *cb;

    if (!g_reload || !callback) {
        return -EINVAL;
    }

    pthread_mutex_lock(&g_reload->lock);

    if (g_reload->callback_count >= CONFIG_RELOAD_MAX_CALLBACKS) {
        pthread_mutex_unlock(&g_reload->lock);
        return -ENOMEM;
    }

    cb = &g_reload->callbacks[g_reload->callback_count];
    cb->callback = callback;
    cb->ctx = ctx;
    cb->active = 1;
    if (name) {
        strncpy(cb->name, name, sizeof(cb->name) - 1);
    } else {
        snprintf(cb->name, sizeof(cb->name), "callback_%d",
                 g_reload->callback_count);
    }

    g_reload->callback_count++;

    pthread_mutex_unlock(&g_reload->lock);

    printf("[CONFIG] Registered reload callback: %s\n", cb->name);
    return 0;
}

int config_reload_start(void)
{
    if (!g_reload || !g_reload->initialized) {
        return -EINVAL;
    }
    if (g_reload->running) {
        return 0;
    }

    g_reload->running = 1;

#ifdef __linux__
    if (g_reload->inotify_fd >= 0) {
        if (pthread_create(&g_reload->watch_thread, NULL,
                           config_watch_thread_inotify, g_reload) != 0) {
            g_reload->running = 0;
            return -errno;
        }
    } else
#endif
    {
        if (pthread_create(&g_reload->watch_thread, NULL,
                           config_watch_thread_poll, g_reload) != 0) {
            g_reload->running = 0;
            return -errno;
        }
    }

    return 0;
}

void config_reload_stop(void)
{
    if (!g_reload || !g_reload->running) {
        return;
    }

    g_reload->running = 0;
    pthread_join(g_reload->watch_thread, NULL);
}

void config_reload_shutdown(void)
{
    if (!g_reload) {
        return;
    }

    config_reload_stop();

#ifdef __linux__
    if (g_reload->inotify_fd >= 0) {
        if (g_reload->watch_fd >= 0) {
            inotify_rm_watch(g_reload->inotify_fd, g_reload->watch_fd);
        }
        close(g_reload->inotify_fd);
    }
#endif

    pthread_mutex_destroy(&g_reload->lock);

    printf("[CONFIG] Config reload shut down (reloads=%lu, errors=%lu)\n",
           (unsigned long)g_reload->reload_count,
           (unsigned long)g_reload->error_count);

    free(g_reload);
    g_reload = NULL;
}

void config_reload_get_stats(uint64_t *reloads, uint64_t *errors,
                             time_t *last_reload)
{
    if (!g_reload) {
        if (reloads) *reloads = 0;
        if (errors) *errors = 0;
        if (last_reload) *last_reload = 0;
        return;
    }

    pthread_mutex_lock(&g_reload->lock);
    if (reloads) *reloads = g_reload->reload_count;
    if (errors) *errors = g_reload->error_count;
    if (last_reload) *last_reload = g_reload->last_reload_time;
    pthread_mutex_unlock(&g_reload->lock);
}
