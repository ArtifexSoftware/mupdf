#include "mupdf/fitz.h"
#include "mupdf/pdf.h"
#include "mupdf/helpers/mu-threads.h"

#include <string.h>
#include <memory.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

#define THREADS 8
#define ITERATIONS 1000
#define KEYS 4

typedef struct thread_data
{
	fz_context *ctx;
	int tid;
} thread_data;

typedef struct dummy_key
{
	FZ_ATOMIC(int refs);
} dummy_key;

typedef struct dummy_value
{
	fz_storable storable;
} dummy_value;

enum action
{
	STORE,
	FIND,
	REMOVE,

	MAX_ACTIONS
};

static mu_mutex mutexes[FZ_LOCK_MAX] = { 0 };
static mu_thread threads[THREADS] = { 0 };
static thread_data thread_datas[THREADS] = { 0 };
static dummy_key keys[KEYS] = { 0 };

static void do_lock(void *user, int lock)
{
	mu_lock_mutex(&mutexes[lock]);
}

static void do_unlock(void *user, int lock)
{
	mu_unlock_mutex(&mutexes[lock]);
}

static fz_locks_context std_locks =
{
	NULL,
	do_lock,
	do_unlock
};

static void *keep_dummy_key(fz_context *ctx, void *key_)
{
	dummy_key *key = (dummy_key *) key_;
	return fz_keep_imp(ctx, key, &key->refs);
}

static void drop_dummy_key(fz_context *ctx, void *key_)
{
	dummy_key *key = (dummy_key *) key_;
	if (fz_drop_imp(ctx, key, &key->refs))
		fz_free(ctx, key);
}

static int cmp_dummy_key(fz_context *ctx, void *a, void *b)
{
	dummy_key *k0 = (dummy_key *) a;
	dummy_key *k1 = (dummy_key *) b;
	return k0 == k1;
}

static void format_dummy_key(fz_context *ctx, char *s, size_t n, void *key_)
{
	dummy_key *key = (dummy_key *) key_;
	fz_snprintf(s, n, "(key %p)", key);
}

static fz_store_type dummy_value_type =
{
	"test value",
	NULL,
	keep_dummy_key,
	drop_dummy_key,
	cmp_dummy_key,
	format_dummy_key,
	NULL,
};

static void drop_dummy_value(fz_context *ctx, fz_storable *storable)
{
	dummy_value *value = (dummy_value *) storable;
	fz_free(ctx, value);
}

static void worker(void *arg)
{
	thread_data *data = (thread_data *) arg;
	int i;

#ifdef _WIN32
	Sleep(1);
#else
	sleep(1);
#endif

	for (i = 0; i < ITERATIONS; ++i)
	{
		int kid = (i + data->tid) % KEYS;
		enum action action = i % MAX_ACTIONS;
		switch (action)
		{
		case STORE:
			dummy_value *value = fz_malloc_struct(data->ctx, dummy_value);
			FZ_INIT_STORABLE(value, 1, drop_dummy_value);
			fz_storable *existing = fz_store_item(data->ctx, &keys[kid], value, sizeof (*value), &dummy_value_type);
			fz_drop_storable(data->ctx, existing);
			fz_drop_storable(data->ctx, &value->storable);
			break;
		case FIND:
			fz_storable *found = fz_find_item(data->ctx, drop_dummy_value, &keys[kid], &dummy_value_type);
			fz_drop_storable(data->ctx, found);
			break;
		case REMOVE:
			fz_remove_item(data->ctx, drop_dummy_value, &keys[kid], &dummy_value_type);
			break;
		}
	}
}

int main(int argc, const char *argv[])
{
	int i;

	for (i = 0; i < FZ_LOCK_MAX; ++i)
		mu_create_mutex(&mutexes[i]);

	for (i = 0; i < KEYS; ++i)
		keys[i].refs = 1;

	thread_datas[0].tid = 0;
	thread_datas[0].ctx = fz_new_context(NULL, &std_locks, 1024);
	if (thread_datas[0].ctx == NULL)
	{
		fprintf(stderr, "Failed to create context\n");
		return 1;
	}

	for (i = 1; i < THREADS; ++i)
	{
		thread_datas[i].tid = i;
		thread_datas[i].ctx = fz_clone_context(thread_datas[0].ctx);

		if (mu_create_thread(&threads[i], worker, &thread_datas[i]))
		{
			fprintf(stderr, "Failed to create thread\n");
			return 1;
		}
	}

	worker(&thread_datas[0]);

	for (i = 1; i < THREADS; ++i)
	{
		mu_destroy_thread(&threads[i]);
		fz_drop_context(thread_datas[i].ctx);
		thread_datas[i].ctx = NULL;
	}

	fz_drop_context(thread_datas[0].ctx);
	thread_datas[0].ctx = NULL;

	for (i = 0; i < FZ_LOCK_MAX; i++)
		mu_destroy_mutex(&mutexes[i]);

	return 0;
}
