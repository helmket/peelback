/* Unpacking stub for packers.py. It finds its imports by hash, like the packers it stands in for. */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#ifdef _WIN64
typedef u64 word;
#define PEB_IN "movq %%gs:0x60, %0"
#define LOADER 0x18
#define FIRST_MODULE 0x10
#define MODULE_BASE 0x30
#define MODULE_NAME 0x60
#define EXPORTS 0x88
#else
typedef u32 word;
#define PEB_IN "movl %%fs:0x30, %0"
#define LOADER 0x0C
#define FIRST_MODULE 0x0C
#define MODULE_BASE 0x18
#define MODULE_NAME 0x30
#define EXPORTS 0x78
#endif

#define AT(type, address) (*(type *)(address))
#define API __stdcall

/* Keep these in step with packers.py. */
enum { COMPRESS = 1, REDIRECT = 4, CHECK_DEBUGGER = 16, WIPE_CONFIG = 32 };

struct section { u32 rva, size, source, stored, flags; };
struct config { u32 flags, key, entry, self, imports, count, unused[2]; struct section sections[10]; };

__asm__(
#ifdef _WIN64
    ".globl start\n"
    "start:\n"
    " push %rcx\n push %rdx\n push %r8\n push %rbx\n push %rsi\n push %rdi\n sub $0x28, %rsp\n"
    " lea config(%rip), %rcx\n call unpack\n"
    " add $0x28, %rsp\n pop %rdi\n pop %rsi\n pop %rbx\n pop %r8\n pop %rdx\n pop %rcx\n jmp *%rax\n .align 16\n"
#else
    ".globl _start\n"
    "_start:\n"
    " pushal\n call 1f\n"
    "1: pop %eax\n add $config - 1b, %eax\n push %eax\n call _unpack\n pop %ecx\n"
    " mov %eax, 0x1c(%esp)\n popal\n jmp *%eax\n .align 16\n"
#endif
    "config: .ascii \"CFGCFGCF\"\n .space 248\n");

typedef word (API *Call1)(word);
typedef word (API *Call2)(word, word);
typedef word (API *Call4)(word, word, word, word);

static word peb(void)
{
    word value;
    __asm__(PEB_IN : "=r"(value));
    return value;
}

static u32 step(u32 hash, u8 letter) { return hash * 33 ^ letter; }

static word find_module(u32 wanted)
{
    word head = AT(word, peb() + LOADER) + FIRST_MODULE, item;

    for (item = AT(word, head); item != head; item = AT(word, item)) {
        u16 *name = AT(u16 *, item + MODULE_NAME);
        u32 hash = 5381;

        if (!name)
            continue;
        for (; *name; name++)
            hash = step(hash, *name >= 'A' && *name <= 'Z' ? *name + 32 : *name);
        if (hash == wanted)
            return AT(word, item + MODULE_BASE);
    }
    return 0;
}

static word find_export(word base, u32 wanted)
{
    word table = base + AT(u32, base + AT(u32, base + 0x3C) + EXPORTS);
    u32 count = AT(u32, table + 24), i;

    for (i = 0; i < count; i++) {
        const u8 *name = (u8 *)(base + AT(u32, base + AT(u32, table + 32) + 4 * i));
        u32 hash = 5381;

        while (*name)
            hash = step(hash, *name++);
        if (hash == wanted) {
            u16 ordinal = AT(u16, base + AT(u32, table + 36) + 2 * i);
            return base + AT(u32, base + AT(u32, table + 28) + 4 * ordinal);
        }
    }
    return 0;
}

static void decrypt(u8 *data, u32 size, u32 key)
{
    for (; size--; data++) {
        key = key * 1664525u + 1013904223u;
        *data ^= key >> 24;
    }
}

static void decompress(u8 *out, const u8 *in, const u8 *end)
{
    while (in < end) {
        u32 control = *in++, bit;

        for (bit = 0; bit < 8 && in < end; bit++) {
            if (control >> bit & 1) {
                u32 distance = in[0] | in[1] << 8, length = in[2] + 4;

                for (in += 3; length--; out++)
                    *out = out[-(int)distance];
            } else {
                *out++ = *in++;
            }
        }
    }
}

/* Writes code that computes the address of an imported function and jumps there. */
static u8 *redirect(u8 *code, word target)
{
#ifdef _WIN64
    *code++ = 0x49; *code++ = 0xBB; AT(word, code) = target ^ 0x11111111; code += 8;
    *code++ = 0x49; *code++ = 0x81; *code++ = 0xF3; AT(u32, code) = 0x11111111; code += 4;
    *code++ = 0x41; *code++ = 0xFF; *code++ = 0xE3;
#else
    *code++ = 0x68; AT(u32, code) = target ^ 0x11111111; code += 4;
    *code++ = 0x81; *code++ = 0x34; *code++ = 0x24; AT(u32, code) = 0x11111111; code += 4;
    *code++ = 0xC3;
#endif
    return code;
}

__attribute__((used)) word unpack(struct config *config)
{
    word base = (word)config - config->self, kernel = find_module(HASH_KERNEL32);
    Call2 get_address = (Call2)find_export(kernel, HASH_GETPROCADDRESS);
    Call1 load_library = (Call1)find_export(kernel, HASH_LOADLIBRARYA);
    Call4 allocate = (Call4)find_export(kernel, HASH_VIRTUALALLOC);
    Call4 protect = (Call4)find_export(kernel, HASH_VIRTUALPROTECT);
    u32 i, j, entry = config->entry;

    if (config->flags & CHECK_DEBUGGER && AT(u8, peb() + 2))
        return 0;
    for (i = 0; i < config->count; i++) {
        struct section *section = &config->sections[i];
        u8 *source = (u8 *)(base + section->source), *target = (u8 *)(base + section->rva);
        u32 previous;

        protect((word)target, section->size, 0x40, (word)&previous);
        decrypt(source, section->stored, config->key + i);
        if (config->flags & COMPRESS) {
            if (source == target) {
                u8 *copy = (u8 *)allocate(0, section->stored, 0x3000, 4);

                for (j = 0; j < section->stored; j++)
                    copy[j] = source[j];
                source = copy;
            }
            decompress(target, source, source + section->stored);
        } else if (source != target) {
            for (j = 0; j < section->stored; j++)
                target[j] = source[j];
        }
    }
    if (config->imports) {
        u8 *list = (u8 *)(base + config->imports) + 4;
        u8 *code = config->flags & REDIRECT ? (u8 *)allocate(0, 0x20000, 0x3000, 0x40) : 0;

        decrypt(list, AT(u32, list - 4), config->key ^ 0x5A5A5A5A);
        while (*list) {
            word module = load_library((word)list), *slot;

            while (*list++)
                ;
            slot = (word *)(base + AT(u32, list));
            for (list += 4; *list; slot++) {
                word function;

                if (*list == 1) {
                    function = get_address(module, AT(u16, list + 1));
                    list += 3;
                } else {
                    function = get_address(module, (word)++list);
                    while (*list++)
                        ;
                }
                *slot = code ? (word)code : function;
                if (code)
                    code = redirect(code, function);
            }
            list++;
        }
    }
    if (config->flags & WIPE_CONFIG)
        for (j = 0; j < 256; j++)
            ((volatile u8 *)config)[j] = 0;
    return base + entry;
}
