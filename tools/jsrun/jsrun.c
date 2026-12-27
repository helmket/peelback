/* Runs one JavaScript program inside QuickJS for unpack_javascript.py.
 *
 * The engine is built without its std and os modules, so a program has no files, no network and no other programs. All it
 * reaches are the stand-ins of prelude.js, which write down what it asks them for. Those talk to unpack_javascript.py in
 * lines of JSON: send() only tells it something, ask() waits for a line in return.
 *
 * Input: a line with the sizes of the prelude and of each form of the program, then these texts. The first form that has no
 * syntax error runs.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "quickjs.h"

enum { MAX_FORMS = 8, MAX_TICKS = 5000, MAX_REFUSED = 16, MAX_INPUT = 64 << 20, MAX_LINE = 8 << 20 };

static JSValue prelude;
static double last, limit;
static size_t written;
static int stopped;
static struct { JSValue promise, reason; } refused[MAX_REFUSED];
static int refusals;

static double now(void)
{
    struct timespec at;
    clock_gettime(CLOCK_MONOTONIC, &at);
    return at.tv_sec + at.tv_nsec / 1e9;
}

static int late(JSContext *ctx, void *opaque)
{
    return now() > limit;
}

/* The next part of the program may take this many seconds, within what is left in total. */
static void allow(double seconds)
{
    double until = now() + seconds;
    limit = until < last ? until : last;
}

static JSValue say(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    if (argc != 1 || !JS_IsString(argv[0]))
        return JS_ThrowTypeError(ctx, "expected a protocol string");
    size_t size;
    const char *text = JS_ToCStringLen(ctx, &size, argv[0]);
    if (!text)
        return JS_EXCEPTION;
    if (size > MAX_LINE || written + size + 1 > (32 << 20) || memchr(text, '\n', size) || memchr(text, '\r', size) || memchr(text, 0, size))
        exit(3);
    written += size + 1;
    if (fwrite(text, 1, size, stdout) != size || putchar('\n') == EOF || fflush(stdout))
        exit(3);
    JS_FreeCString(ctx, text);
    return JS_UNDEFINED;
}

static JSValue ask(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    static char *line;
    JSValue done = say(ctx, this_val, argc, argv);
    if (JS_IsException(done))
        return done;
    if (!line)
        line = malloc(MAX_LINE + 2);
    if (!line || !fgets(line, MAX_LINE + 2, stdin))
        exit(3);
    size_t size = strlen(line);
    if (!size || line[size - 1] != '\n')
        exit(3);
    return JS_NewStringLen(ctx, line, size - 1);
}

/* End what runs right now, past every handler in it. With an argument, what waits to run still does. */
static JSValue stop(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv)
{
    stopped = !(argc && JS_ToBool(ctx, argv[0]));
    JS_ThrowInternalError(ctx, "stopped");
    JSValue error = JS_GetException(ctx);
    JS_SetUncatchableError(ctx, error);
    return JS_Throw(ctx, error);
}

static JSValue call(JSContext *ctx, const char *name, int argc, JSValueConst *argv)
{
    JSValue function = JS_GetPropertyStr(ctx, prelude, name);
    JSValue result = JS_Call(ctx, function, JS_UNDEFINED, argc, argv);
    JS_FreeValue(ctx, function);
    return result;
}

static JSValue code_of(JSContext *ctx, JSValueConst object, void *opaque)
{
    return call(ctx, "codeOf", 1, &object);
}

static int before_compiling(JSContext *ctx, const JSCompileInfo *info, void *opaque)
{
    JSValueConst arguments[] = {info->body_string, JS_NewInt32(ctx, info->type == JS_COMPILE_FUNCTION ? info->param_count + 1 : 0)};
    JSValue result = call(ctx, "code", 2, arguments);
    int failed = JS_IsException(result);
    JS_FreeValue(ctx, result);
    return failed ? -1 : 0;
}

/* Tell the prelude about an error that nothing in the program handles. */
static void report(JSContext *ctx)
{
    JSValue error = JS_GetException(ctx);
    if (JS_IsError(error) && !JS_IsUncatchableError(error)) {
        JSValue done = call(ctx, "failed", 1, (JSValueConst[]){error});
        if (JS_IsException(done))
            JS_FreeValue(ctx, JS_GetException(ctx));
        JS_FreeValue(ctx, done);
    } else if (now() > limit) {
        allow(1);
        JS_FreeValue(ctx, call(ctx, "slow", 0, NULL));
    }
    JS_FreeValue(ctx, error);
}

/* A promise that failed. Something can still handle it until the end of the current jobs. */
static void refuse(JSContext *ctx, JSValueConst promise, JSValueConst reason, bool handled, void *opaque)
{
    if (!handled && refusals < MAX_REFUSED) {
        refused[refusals].promise = JS_DupValue(ctx, promise);
        refused[refusals++].reason = JS_DupValue(ctx, reason);
        return;
    }
    for (int i = 0; handled && i < refusals; i++)
        if (JS_VALUE_GET_PTR(refused[i].promise) == JS_VALUE_GET_PTR(promise)) {
            JS_FreeValue(ctx, refused[i].promise);
            JS_FreeValue(ctx, refused[i].reason);
            refused[i--] = refused[--refusals];
        }
}

static void run_jobs(JSRuntime *rt)
{
    JSContext *ctx = JS_GetRuntimeOpaque(rt), *from;
    int left;
    while (!stopped && now() < limit && (left = JS_ExecutePendingJob(rt, &from)))
        if (left < 0)
            report(ctx);
    while (refusals) {
        refusals--;
        JS_FreeValue(ctx, refused[refusals].promise);
        JS_Throw(ctx, refused[refusals].reason);
        report(ctx);
    }
}

int main(int argc, char **argv)
{
    size_t sizes[MAX_FORMS + 1];
    char *texts[MAX_FORMS + 1], header[256], *at = header;
    int count = 0;
    if (argc != 3 || !fgets(header, sizeof header, stdin))
        return 2;
    double seconds = atof(argv[1]);
    last = now() + seconds;
    for (char *end; count <= MAX_FORMS; at = end) {
        sizes[count] = strtoul(at, &end, 10);
        if (end == at)
            break;
        count++;
    }
    size_t total = 0;
    for (int i = 0; i < count; i++) {
        if (sizes[i] > (16 << 20) || sizes[i] > MAX_INPUT - total)
            return 2;
        texts[i] = malloc(sizes[i] + 1);
        if (!texts[i] || fread(texts[i], 1, sizes[i], stdin) != sizes[i])
            return 2;
        texts[i][sizes[i]] = 0;
        total += sizes[i];
    }
    if (count < 2)
        return 2;

    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = rt ? JS_NewContext(rt) : NULL;
    if (!ctx)
        return 2;
    JS_SetMemoryLimit(rt, (size_t)atol(argv[2]) << 20);
    JS_SetMaxStackSize(rt, 3 << 20);
    JS_SetInterruptHandler(rt, late, NULL);
    JS_SetRuntimeOpaque(rt, ctx);
    JS_SetHostPromiseRejectionTracker(rt, refuse, NULL);
    allow(seconds);

    JSValue make = JS_Eval(ctx, texts[0], sizes[0], "prelude", JS_EVAL_TYPE_GLOBAL);
    free(texts[0]);
    JSValue functions[] = {JS_NewCFunction(ctx, say, "say", 1), JS_NewCFunction(ctx, ask, "ask", 1), JS_NewCFunction(ctx, stop, "stop", 0)};
    prelude = JS_IsException(make) ? make : JS_Call(ctx, make, JS_UNDEFINED, 3, (JSValueConst *)functions);
    if (JS_IsException(prelude)) {
        JSValue error = JS_GetException(ctx);
        const char *text = JS_ToCString(ctx, error);
        fprintf(stderr, "prelude: %s\n", text ? text : "?");
        return 4;
    }
    static const JSDynamicCodeHooks hooks = {code_of, before_compiling};
    JS_SetDynamicCodeHooks(rt, &hooks, NULL);

    allow(seconds / 2);
    int form = 1;
    JSValue program = JS_UNDEFINED;
    for (; form < count; form++) {
        program = JS_Eval(ctx, texts[form], sizes[form], "program", JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_COMPILE_ONLY);
        if (!JS_IsException(program))
            break;
        JSValue error = JS_GetException(ctx);
        if (now() > limit) {
            JS_FreeValue(ctx, error);
            allow(1);
            JS_FreeValue(ctx, call(ctx, "slow", 0, NULL));
            return 0;
        }
        if (form == 1)
            JS_FreeValue(ctx, call(ctx, "syntax", 1, (JSValueConst[]){error}));
        JS_FreeValue(ctx, error);
    }
    for (int i = 1; i < count; i++)
        free(texts[i]);
    JSValue which = JS_NewInt32(ctx, form < count ? form : 0);
    JS_FreeValue(ctx, call(ctx, "chosen", 1, (JSValueConst[]){which}));
    if (form == count)
        return 0;
    JSValue result = JS_EvalFunction(ctx, program);
    if (JS_IsException(result))
        report(ctx);
    JS_FreeValue(ctx, result);
    run_jobs(rt);

    /* Timers, handlers and answers from the network, one after another. */
    for (int i = 0; i < MAX_TICKS && !stopped && now() < last; i++) {
        allow(seconds / 8);
        JSValue more = call(ctx, "tick", 0, NULL);
        if (JS_IsException(more)) {
            report(ctx);
            more = JS_TRUE;
        }
        int left = JS_ToBool(ctx, more);
        run_jobs(rt);
        if (left <= 0)
            break;
    }
    allow(seconds);
    JS_FreeValue(ctx, call(ctx, "finish", 0, NULL));
    fflush(stdout);
    /* The process ends here, so nothing needs to be given back piece by piece. */
    _Exit(0);
}
