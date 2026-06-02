#include "mupdf/fitz.h"
#include "mupdf/pdf.h"
#include "mupdf/helpers/mu-threads.h"

#include <string.h>
#include <memory.h>
#include <time.h>

typedef struct
{
	fz_context *ctx;
	int thread_num;
	int num_renders;
} thread_data;

static int csv = 0;

int num_pages;
fz_display_list **pages = NULL;

static void
doc_test_thread(void *arg)
{
	thread_data *td = (thread_data *)arg;
	fz_context *ctx = td->ctx;
	int thread_num = td->thread_num;
	int num_renders = td->num_renders;
	fz_document *doc = NULL;
	fz_pixmap *pix;
	int i;

	fz_var(doc);

	fz_try(ctx)
	{
		doc = fz_open_document(ctx, "thirdparty/brotli/docs/brotli-comparison-study-2015-09-22.pdf");

		for (i = 0; i < num_renders; i++)
		{
			pix = fz_new_pixmap_from_page_number(ctx, doc, (thread_num +i) % num_pages, fz_identity, fz_device_rgb(ctx), 0);
			fz_drop_pixmap(ctx, pix);
		}
	}
	fz_always(ctx)
		fz_drop_document(ctx, doc);
	fz_catch(ctx)
		fz_report_error(ctx);
}

static void
dl_test_thread(void *arg)
{
	thread_data *td = (thread_data *)arg;
	fz_context *ctx = td->ctx;
	int thread_num = td->thread_num;
	int num_renders = td->num_renders;
	fz_pixmap *pix;
	int i;

	for (i = 0; i < num_renders; i++)
	{
		pix = fz_new_pixmap_from_display_list(ctx, pages[(thread_num +i) % num_pages], fz_identity, fz_device_rgb(ctx), 0);
		fz_drop_pixmap(ctx, pix);
	}
}

static float comparison_time = 0;

static double
my_clock(void)
{
	struct timespec time;

	timespec_get(&time, TIME_UTC);

	return time.tv_sec + time.tv_nsec / 1e9;
}

static int
run_test(int num_threads, int nr, fz_locks_context *locks, void (*test_fn)(void *))
{
	fz_context *ctx;
	fz_document *doc = NULL;
	int i, n = 0;
	mu_thread threads[1024] = { 0 };
	thread_data td[1024] = { 0 };
	double start, end;
	float t;

	ctx = fz_new_context(NULL, locks, FZ_STORE_DEFAULT);
	if (ctx == NULL)
	{
		fprintf(stderr, "Failed to create context");
		return 1;
	}

	fz_var(doc);
	fz_var(pages);
	fz_var(n);
	fz_var(threads);

	fz_try(ctx)
	{
		fz_register_document_handlers(ctx);

		doc = fz_open_document(ctx, "thirdparty/brotli/docs/brotli-comparison-study-2015-09-22.pdf");

		num_pages = n = fz_count_pages(ctx, doc);
		pages = fz_malloc_struct_array(ctx, n, fz_display_list *);

		for (i = 0; i < n; i++)
			pages[i] = fz_new_display_list_from_page_number(ctx, doc, i);

		start = my_clock();
		for (i = 0; i < num_threads; i++)
		{
			int ret;
			td[i].ctx = fz_clone_context(ctx);
			td[i].thread_num = i;
			td[i].num_renders = nr;
			if (i != 0)
			{
				ret = mu_create_thread(&threads[i], test_fn, &td[i]);
				if (ret)
					fz_throw(ctx, FZ_ERROR_SYSTEM, "Thread creation failed");
			}
		}
		/* We don't fork a thread for the 0th one. Otherwise when we test 'n' threads,
		 * we'd really be testing n+1 threads, with 1 of them (this one) doing nothing
		 * except waiting for the others to all finish. This upsets the 'total time
		 * waiting' figure given by tools such as vtune. */
		test_fn(&td[0]);
		for (i = 0; i < num_threads; i++)
		{
			if (i != 0)
				mu_destroy_thread(&threads[i]);
			fz_drop_context(td[i].ctx);
			td[i].ctx = NULL;
		}
		end = my_clock();
		t = end-start;
		if (comparison_time == 0)
			comparison_time = t;
		if (csv)
			printf("%g,", t);
		else
			printf("%d threads: each %d renders, in %g s (equiv %g s) (factor %g)\n", num_threads, nr, t, t*num_threads, t/comparison_time);

	}
	fz_always(ctx)
	{
		for (i = 0; i < num_threads; i++)
		{
			if (i != 0)
				mu_destroy_thread(&threads[i]);
			fz_drop_context(td[i].ctx);
			td[i].ctx = NULL;
		}
		for (i = 0; i < n; i++)
			fz_drop_display_list(ctx, pages[i]);
		fz_free(ctx, pages);
		fz_drop_document(ctx, doc);
	}
	fz_catch(ctx)
	{
		fz_report_error(ctx);
	}

	fz_drop_context(ctx);

	return 0;
}

static mu_mutex mutexes[FZ_LOCK_MAX] = { 0 };

static void
do_lock(void *user, int lock)
{
	mu_lock_mutex(&mutexes[lock]);
}

static void
do_unlock(void *user, int lock)
{
	mu_unlock_mutex(&mutexes[lock]);
}

fz_locks_context std_locks =
{
	NULL,
	do_lock,
	do_unlock
};


int main(int argc, const char *argv[])
{
	int ret;
	int i;

	if (argc > 1 && !strcmp(argv[1], "-csv"))
		csv = 1;

	for (i = 0; i < FZ_LOCK_MAX; i++)
		mu_create_mutex(&mutexes[i]);

	if (!csv)
		printf("Document testing\n");
	comparison_time = 0;
	ret = run_test(1, 1280, &std_locks, doc_test_thread);
	ret = run_test(2, 640, &std_locks, doc_test_thread);
	ret = run_test(4, 320, &std_locks, doc_test_thread);
	ret = run_test(8, 160, &std_locks, doc_test_thread);

	if (!csv)
		printf("DisplayList testing\n");
	comparison_time = 0;
	ret = run_test(1, 1280, &std_locks, dl_test_thread);
	ret = run_test(2, 640, &std_locks, dl_test_thread);
	ret = run_test(4, 320, &std_locks, dl_test_thread);
	ret = run_test(8, 160, &std_locks, dl_test_thread);

	for (i = 0; i < FZ_LOCK_MAX; i++)
		mu_destroy_mutex(&mutexes[i]);

	if (csv)
		printf("\n");

	return ret;
}
