/*
* Copyright 2026 Rochus Keller <mailto:me@rochus-keller.ch>
*
* Boot linker for the AOS (Bluebottle) operating system
*
* Standalone C99 port derived from multibootlinker.c, adapted for AOS.
* Emulates the AOS heap layout (NewSys, NewType, AllocateModule) and
* module descriptor format (AosModules.Module, 172 bytes).
* Uses VarByName to dynamically patch root/initBlock in AosModules.
*
* Notes:
* - Targets 32-bit little-endian OM object files (OFVersion 0x0AF).
* - SysFixes point to AosHeap / AosActive kernel procedures.
* - Command names starting with '$' are treated as parameterized commands.
* - Architecture-specific code generation is abstracted via ArchOps function
*   pointers, making it easy to add new targets without modifying the core linker.
*
* compile e.g. with:
*   cc -std=c99 -O2 -Wall -Wextra -o aosbootlinker aosbootlinker.c
*
* The following is the license that applies to this copy of the
* file. For a license to use the file under conditions
* other than those described here, please email to me@rochus-keller.ch.
*
* GNU General Public License Usage
* This file may be used under the terms of the GNU General Public
* License (GPL) versions 2.0 or 3.0 as published by the Free Software
* Foundation and appearing in the file LICENSE.GPL included in
* the packaging of this file. Please review the following information
* to ensure GNU General Public Licensing requirements will be met:
* http://www.fsf.org/licensing/licenses/info/GPLv2.html and
* http://www.gnu.org/copyleft/gpl.html.
*/

#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Constants (from BootLinker.Mod) */

enum {
    /* SysFix constants – AOS kernel targets */
    newSF = 0,          // "new", "AosHeap.NewRec"
    sysnewSF = 1,       // "sysnew", "AosHeap.NewSys"
    newarrSF = 2,       // "newarr", "AosHeap.NewArr"
    StartSF = 3,        // "start", "AosActive.CreateProcess"
    PassivateSF = 4,    // "passivate", "AosActive.Await"
    ActivateSF = 5,     // "activate", ""
    LockSF = 6,         // "lock", "AosActive.Lock"
    UnlockSF = 7,       // "unlock", "AosActive.Unlock"
    divmodSF = 8,       // "divmod", "DivSupport.DivMod32"
    newProtRecSF = 9,   // "newprot", "AosHeap.NewProtRec" (PROVISORIC: OP2 workaround)
    copyarraySF = 10,
    CurProcSF = 11,     // "", ""
    commandSF = 12,     // "command", ""
    /* 13..16 removed (listSF, modDescSF, expDescSF not used in AOS) */
    objectSF = 16,      // "", ""
    /* Software arithmetic sysfixes (for future F64 soft-float) */
    f64addSF = 17,      // "f64add", soft-float64 add
    f64subSF = 18,      // "f64sub", soft-float64 sub
    f64mulSF = 19,      // "f64mul", soft-float64 mul
    f64divSF = 20,      // "f64div", soft-float64 div
    f64cmpSF = 21,      // "f64cmp", soft-float64 compare
    f64cvtifSF = 22,    // "f64cvtif", int-to-float64
    f64cvtfiSF = 23,    // "f64cvtfi", float64-to-int
    f64negSF = 24,      // "f64neg", soft-float64 negate
    f64absSF = 25,      // "f64abs", soft-float64 abs
    MaxSF = 26,
};

enum {
    Boundary = 32,
    PageSize = 4096,

    /* AOS heap constants (cf. AosHeap, AosLinker0) */
    AosBlockSize = 32,
    AosProtOfs = 48,           /* AosBlockSize + 16 */
    AosProtPtrCount = 5,
    AosMinPtrOfs = (int32_t)0xC0000000, /* -0x40000000 */
    AosModuleDescSize = 172,   /* sizeof(AosModules.Module) */
    AosCommandRecSize = 40,    /* Name(32) + proc(4) + parproc(4) */
    AosArrHdrSize = 16,        /* array header: 4 fields of 4 bytes */
    AosArrLenOfs = 12,         /* offset of dimension 0 in array header */

    OFVersion = 0x0AF,

    PaddingSize = 64,

    /* FindAdr modes */
    Proc = 0,
    Var = 1,

    /* EU constants */
    EUEnd = 0,
    EURecord = 1,
    EUobjScope = 0,
    EUrecScope = 1,
    EUerrScope = -1,

    ExtTabWordSize = 16,

    DefMaxImport = 64,
    DefMaxStruct = 32,
    DefMaxReimp = 32,
};

#define EUProcFlag 0x80000000u

#define DEFAULT_STACK_SIZE 8192

static int32_t stackSize = DEFAULT_STACK_SIZE;

static bool Trace = true;
static bool TraceMore = false;
static bool hypToSvc = false;     /* --hyp-to-svc: emit HYP->SVC mode switch (RPi) */
static bool coreParking = false;  /* --core-parking: park secondary cores in WFE loop (RPi) */
static bool debugLoop = false;    /* --debug-loop: emit register-based infinite loop at start */

/* Basic types */

typedef char Name[32];
typedef char ModuleName[32];

typedef struct Module Module;
typedef struct TypeDesc TypeDesc;
typedef struct ExportDesc ExportDesc;

typedef struct {
    int32_t a, b, c, len;
} ArrayDesc;

enum { ArrayDescSize = 16, TagSize = 4 };
/* AosHeap flag-bit values (bit indices in the block/tag word): ArrayBit=1 -> 2 */
enum { AosArrayBit = 2 };

typedef struct {
    Name name;
    int32_t adr;
    bool has_param; /* AOS: true if command name started with '$' */
} CommandDesc;

typedef struct {
    int16_t mthNo;
    int16_t entryNo;
} NewMethod;

struct ExportDesc {
    int32_t fp;
    int32_t adr;
    int16_t nofExp;
    ExportDesc *dsc; /* array of ExportDesc, length nofExp */

    /* Linker-only bookkeeping */
    int32_t Adr;
    bool done;
    TypeDesc *type;
};

typedef struct {
    int32_t fp;
    int32_t adr;
    int32_t nofExp;
    int32_t dsc;
} DumpExportDesc;

struct TypeDesc {
    int32_t size;
    int32_t nofMethods;
    int32_t nofNewMethods;
    int32_t nofPtrs;
    int32_t tdAdr;       /* address of the TD center (recSize field - 4) */
    int32_t blockAdr;    /* address of the RecBlk data start (blockStart + 4) = TypeDesc pointer */
    int32_t tdEntry;
    int32_t tdSize;
    int32_t padSize;
    int32_t baseMod;
    int32_t baseEntry;
    Name name;
    NewMethod *newMethods;
    int32_t *ptrOffset;
    TypeDesc *baseType;
    int32_t extlev;
    bool initialized;
    bool isProtected;  /* true if type has EXCLUSIVE methods (needs NewProtRec) */
    Module *module;
};

typedef void (*TerminationHandler)(void);

struct Module {
    /* Normal module data */
    Module *link;
    Name name;
    bool init;
    int32_t refcnt;
    int32_t sb;

    uint32_t *entries;      /* nofEntries */
    CommandDesc *cmds;      /* nofCmds */
    int32_t *ptrTab;        /* nofPtrs */
    TypeDesc **tdescs;      /* nofTds (array of pointers) */
    Module **imports;       /* nofImps */

    uint8_t *data;          /* dataSize+conSize */
    uint8_t *code;          /* codeSize */
    uint8_t *refs;          /* refSize */

    int32_t publics;
    int32_t privates;

    /* These are present in the Oberon runtime ModuleDesc, but used here mainly
   * for image layout */
    int32_t nofimp;
    int32_t *import; /* DefMaxImport */
    int32_t nofstrc;
    int32_t *strct;  /* DefMaxStruct */
    int32_t nofreimp;
    int32_t *reimp;  /* DefMaxReimp */

    ExportDesc exportTree;
    TerminationHandler term;

    /* Linker-only */
    int32_t base;
    int32_t imageSize;
    int32_t codeBase;
    int32_t refBase;

    int32_t expAdr;
    int32_t expSize;
    int32_t expPadding;

    int32_t typeTableSize;
    int32_t typeTableAdr;

    int32_t modDescAdr;

    int32_t dataSize;
    int32_t conSize;
    int32_t codeSize;
    int32_t refSize;

    int32_t nofEntries;
    int32_t nofCmds;
    int32_t nofImps;
    int32_t nofTds;
    int32_t nofPtrs;
};

typedef struct InitPointNode InitPointNode;
struct InitPointNode {
    int32_t entryPoint;
    Module *object;
    InitPointNode *next;
};

typedef struct {
    uint8_t mod;
    uint8_t entry;
    uint32_t link;  /* byte offset (ARM32: stored as word count, multiplied back) */
} LinkEntry;

typedef struct {
    uint8_t mod;
    int16_t entry;
    int16_t nofFixups;
    uint32_t *offset; /* nofFixups, byte offsets (ARM32: stored as word count, multiplied back) */
} DataLinkEntry;

typedef struct {
    Name name;
    Name module;
    Name command;
    int32_t adr;
} SysFixEntry;

/* DumpModuleDesc (written verbatim in Oberon version) */
typedef struct {
    int32_t link;
    Name name;
    uint8_t init;
    uint8_t trapped;
    uint16_t pad0;
    int32_t refcnt;
    int32_t sb;
    int32_t entries;
    int32_t cmds;
    int32_t ptrTab;
    int32_t tdescs;
    int32_t imports;
    int32_t data;
    int32_t code;
    int32_t refs;
    int32_t publics;
    int32_t privates;
    int32_t nofimp;
    int32_t import;
    int32_t nofstrc;
    int32_t strct;
    int32_t nofreimp;
    int32_t reimp;
    DumpExportDesc exportDesc;
    int32_t term;
} DumpModuleDesc;

/* Architecture abstraction */

typedef struct ArchOps ArchOps;
struct ArchOps {
    const char *name;

    /* Size of one call instruction in bytes (5 for x86 CALL rel32, 4 for ARM BL / RV32 JAL) */
    int32_t call_instr_size;

    /* Size of the halt/idle sequence in bytes */
    int32_t halt_seq_size;

    /* Patch a procedure-call fixup chain in the in-memory code buffer.
     * Walks the linked list starting at code[link], following msw() links.
     * Writes the architecture-specific call/branch encoding targeting 'target'. */
    void (*PatchFunctionCall)(uint8_t *code, int32_t codeImgBase, int32_t link, int32_t target);

    /* Emit one call instruction to the output file at the given PC, targeting 'target'. */
    void (*WriteCallInstruction)(FILE *out, int32_t target, int32_t pc);

    /* Emit the halt/idle sequence at the end of the init code block. */
    void (*EmitHaltSequence)(FILE *out);

    /* Emit the stack initialization preamble into the init code block.
     * Returns the number of bytes emitted (0 if not applicable).
     * 'initial_sp' is the desired initial stack pointer value.
     * 'multiboot' indicates whether to push Multiboot info (x86-specific). */
    int32_t (*EmitStackPreamble)(FILE *out, int32_t initial_sp, bool multiboot);

    /* Patch the image header at the beginning of the output file.
     * 'base' is the image base address, 'entry' is the entry point address,
     * 'size' is the total image size, 'ramSize' is optional RAM size (0 if unused). */
    void (*PatchImageHeader)(FILE *out, int32_t base, int32_t entry,
                             int32_t size, int32_t ramSize);

    /* Patch a Multiboot header at the beginning of the output file.
     * Returns false if Multiboot is not supported on this architecture. */
    bool (*PatchMultibootHeader)(FILE *out, int32_t base, int32_t entry, int32_t size);
    
    /* Size of the debug loop sequence in bytes */
    int32_t debug_loop_size;

    /* Emit a register-based infinite loop for GDB attachment. */
    int32_t (*EmitDebugLoop)(FILE *out);
};

/* ArchOps instances are defined after the arch-specific implementations below. */
static const ArchOps arch_i386, arch_arm32, arch_rv32;
static const ArchOps *arch = &arch_i386; /* default */

/* Globals */

static SysFixEntry SysFix[MaxSF];
static Module *objectList = NULL;
static bool includeRefs = true;

static int32_t imageBase = -1;
static int32_t imageSize = 0;
static int32_t ramSize = 0;

static int32_t nofEntryPoints = 0;
static InitPointNode *initPointList = NULL;

static uint8_t padding[PaddingSize];

static char extension[] = ".Obj";

static FILE *logFile = NULL;

static char* modulePath = NULL;

/* last loader error */
static int32_t res = 0;

/* res codes */
enum {
    done = 0,
    fileNotFound = 1,
    invalidObjFile = 2,
    corruptedObjFile = 4,
    cmdNotFound = 5,
    moduleNotFound = 6,
    notEnoughSpace = 7,
    refCntNotZero = 8,
    cyclicImport = 9,
    incompImport = 16,
};

/* Utility: logging */

static void log_close(void);

static void log_open(const char *path) {
    logFile = fopen(path, "wb");
    if (!logFile) {
        fprintf(stderr, "bootlinker: failed to open log file %s: %s\n", path, strerror(errno));
        exit(1);
    }
}

static void log_stdout() {
    logFile = stdout;
}

static void log_close(void) {
    if (logFile && logFile != stdout) {
        fclose(logFile);
        logFile = NULL;
    }
}

static void log_puts(const char *s) {
    if (logFile)
        fputs(s, logFile);
}

static void log_ch(char c) {
    if (logFile)
        fputc((unsigned char)c, logFile);
}

static void log_ln(void) {
    if (logFile)
        fputc('\n', logFile);
}

static void log_hex(int32_t x) {
    if (!logFile)
        return;
    fprintf(logFile, "%08" PRIX32 "H", (uint32_t)x);
}

static void log_int(int32_t x) {
    if (!logFile)
        return;
    fprintf(logFile, "%d", x);
}

static void dump_addr(int32_t next, const char *msg) {
    if (!Trace)
        return;
    log_hex(next);
    log_puts(" -- +");
    log_int(next % 32);
    log_puts("  ");
    log_puts(msg);
    log_ln();
}

static void err_msg(int32_t n, const char *name) {
    if ((res == done) && (n != 0)) {
        res = n;
        if (logFile) {
            log_puts(name);
            switch (n) {
            case fileNotFound:
            case moduleNotFound:
                log_puts(" not found");
                break;
            case invalidObjFile:
                log_puts(" not an obj-file");
                break;
            case corruptedObjFile:
                log_puts(" corrupted obj file");
                break;
            case notEnoughSpace:
                log_puts(" not enough space");
                break;
            case refCntNotZero:
                log_puts(" reference count not zero");
                break;
            case cyclicImport:
                log_puts(" imported cyclic");
                break;
            case cmdNotFound:
                log_puts(" not found");
                break;
            default:
                log_puts(" unknown error code");
                break;
            }
            log_ln();
        }
    }
}

static void halt_msg(const char *msg) {
    log_close();
    fflush(stdout);
    fprintf(stderr, "BootLinker Error: %s\n", msg);
    exit(100);
}

static void sysfix_warning(int i) {
    if (SysFix[i].adr == 0) {
        fprintf(stderr, "warning: system fixup '%s' not resolved\n", SysFix[i].name);
    }
}


/* Utility: string handling */

static void str_concat(const char *s1, const char *s2, char *out, size_t out_sz) {
    if (out_sz == 0)
        return;
    out[0] = 0;
    strncat(out, s1, out_sz - 1);
    strncat(out, s2, out_sz - 1 - strlen(out));
}

static void extract_names(const char *in, char *module, size_t module_sz, char *proc, size_t proc_sz) {
    const char *dot = strchr(in, '.');
    if (!dot) {
        snprintf(module, module_sz, "%s", in);
        proc[0] = 0;
        return;
    }
    size_t mlen = (size_t)(dot - in);
    if (mlen >= module_sz) mlen = module_sz - 1;
    memcpy(module, in, mlen);
    module[mlen] = 0;
    snprintf(proc, proc_sz, "%s", dot + 1);
}

/* Utility: endian read/write */

static uint8_t read_u8(FILE *f) {
    int c = fgetc(f);
    if (c == EOF)
        halt_msg("Unexpected EOF");
    return (uint8_t)c;
}

static void read_bytes(FILE *f, void *buf, size_t n) {
    if (n == 0)
        return;
    const int m = fread(buf, 1, n, f);
    if ( m != n)
        halt_msg("Unexpected EOF while reading bytes");
}

static uint16_t read_u16_le(FILE *f) {
    uint8_t lo = read_u8(f);
    uint8_t hi = read_u8(f);
    return (uint16_t)(lo | ((uint16_t)hi << 8));
}

static int16_t read_i16_le(FILE *f) {
    return (int16_t)read_u16_le(f);
}

static uint32_t read_u32_le(FILE *f) {
    uint32_t b0 = read_u8(f);
    uint32_t b1 = read_u8(f);
    uint32_t b2 = read_u8(f);
    uint32_t b3 = read_u8(f);
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

static int32_t read_i32_le(FILE *f) {
    return (int32_t)read_u32_le(f);
}

/* Oberon Files.ReadNum encoding (matches GetNum pattern in BootLinker.Mod) */
static int32_t read_num(FILE *f) {
    int32_t n = 0;
    int shift = 0;
    uint8_t x = read_u8(f);
    while (x >= 128) {
        n += (int32_t)(x - 128) << shift;
        shift += 7;
        x = read_u8(f);
    }
    int32_t last = (int32_t)(x & 0x3F);
    if (x & 0x40) last -= 0x40;
    n += last << shift;
    return n;
}

/* ReadString variant used in object files (0-terminated OR last byte with high bit set). */
static void read_string(FILE *f, char *out, size_t out_sz) {
    if (out_sz == 0) return;
    size_t i = 0;
    while (1) {
        uint8_t ch = read_u8(f);
        if (ch == 0) {
            out[i < out_sz ? i : out_sz - 1] = 0;
            return;
        }
        if (ch > 0x7F) {
            if (i + 1 < out_sz) out[i++] = (char)(ch - 0x80);
            out[i < out_sz ? i : out_sz - 1] = 0;
            return;
        }
        if (i + 1 < out_sz) out[i++] = (char)ch;
    }
}

static void write_u8(FILE *f, uint8_t v) {
    if (fputc(v, f) == EOF)
        halt_msg("write failed");
}

static void write_u16_le(FILE *f, uint16_t v) {
    write_u8(f, (uint8_t)(v & 0xFF));
    write_u8(f, (uint8_t)((v >> 8) & 0xFF));
}

static void write_u32_le(FILE *f, uint32_t v) {
    write_u8(f, (uint8_t)(v & 0xFF));
    write_u8(f, (uint8_t)((v >> 8) & 0xFF));
    write_u8(f, (uint8_t)((v >> 16) & 0xFF));
    write_u8(f, (uint8_t)((v >> 24) & 0xFF));
}

static void write_i32_le(FILE *f, int32_t v) {
    write_u32_le(f, (uint32_t)v);
}

static void write_bytes(FILE *f, const void *buf, size_t n) {
    if (n == 0) return;
    if (fwrite(buf, 1, n, f) != n)
        halt_msg("write bytes failed");
}

static void seek_abs(FILE *f, long pos) {
    if (fseek(f, pos, SEEK_SET) != 0)
        halt_msg("seek failed");
}

static long tell_abs(FILE *f) {
    long p = ftell(f);
    if (p < 0)
        halt_msg("ftell failed");
    return p;
}

/* Utility: arithmetic */

static int32_t align_up(int32_t num, int32_t boundary) {
    uint32_t u = (uint32_t)num;
    uint32_t b = (uint32_t)boundary;
    uint32_t mod = u % b;
    if (mod != 0) u += b - mod;
    return (int32_t)u;
}

static int32_t lsw(int32_t x) {
    return (int32_t)((uint32_t)x & 0xFFFFu);
}

static int32_t msw(int32_t x) {
    return (int32_t)((uint32_t)x >> 16);
}

static int32_t and32(int32_t x, int32_t y) {
    return (int32_t)((uint32_t)x & (uint32_t)y);
}

/* Module list handling */

static Module *find_module(const char *name) {
    Module *t = objectList;
    while (t && strcmp(t->name, name) != 0) t = t->link;
    return t;
}

/* AOS heap size helpers (cf. AosLinker0/AosLinker AllocateModule) */

static int32_t aos_arr_size(int32_t elements, int32_t elemSize) {
    return ((elements * elemSize + AosArrHdrSize + 4 + 15) / 16) * 16;
}

static int32_t aos_newsys_block_size(int32_t payload) {
    return (payload + 4 + 24 + AosBlockSize - 1) & ~(AosBlockSize - 1);
}

static int32_t aos_newmodule_block_size(void) {
    return (AosModuleDescSize + 4 + AosProtOfs + AosBlockSize - 1) & ~(AosBlockSize - 1);
}

static void insert_module_sorted(Module *o) {
    if (!objectList) {
        objectList = o;
        o->link = NULL;
        return;
    }
    Module *t = objectList;
    while (t->link && t->link->base < o->base) t = t->link;
    o->link = t->link;
    t->link = o;
}

static void add_init_point(int32_t entryPoint, Module *object) {
    InitPointNode *node = (InitPointNode *)calloc(1, sizeof(*node));
    if (!node)
        halt_msg("out of memory");
    node->entryPoint = entryPoint;
    node->object = object;
    node->next = NULL;
    if (!initPointList) {
        initPointList = node;
    } else {
        InitPointNode *p = initPointList;
        while (p->next) p = p->next;
        p->next = node;
    }
    nofEntryPoints++;
}

/* SysFix initialization */

static void init_sysfix(int idx, const char *name, const char *module, const char *command, bool autofix) {
    snprintf(SysFix[idx].name, sizeof(SysFix[idx].name), "%s", name);
    if( autofix )
    {
        snprintf(SysFix[idx].module, sizeof(SysFix[idx].module), "%s", module);
        snprintf(SysFix[idx].command, sizeof(SysFix[idx].command), "%s", command);
    }
    SysFix[idx].adr = 0;
}

/* AOS does not use DumpModuleDesc; module descriptor is 172 bytes in-image */

static void initialise(void) {
    objectList = NULL;
    includeRefs = true;
    res = done;

    memset(SysFix, 0, sizeof(SysFix));

    /* AOS kernel targets – always resolved automatically */
    init_sysfix(newSF, "new", "AosHeap", "NewRec", true);
    init_sysfix(sysnewSF, "sysnew", "AosHeap", "NewSys", true);
    init_sysfix(newarrSF, "newarr", "AosHeap", "NewArr", true);

    init_sysfix(StartSF, "start", "AosActive", "CreateProcess", true);
    init_sysfix(PassivateSF, "passivate", "AosActive", "Await", true);
    init_sysfix(ActivateSF, "activate", "", "", 0);
    init_sysfix(LockSF, "lock", "AosActive", "Lock", true);
    init_sysfix(UnlockSF, "unlock", "AosActive", "Unlock", true);
    init_sysfix(divmodSF, "divmod", "DivSupport", "DivMod32", true);
    /* PROVISORIC: OP2 v2.3.7 generates kernel call 253 (NewRec) for ALL
     * NEW operations, including protected/active objects.  The AOS runtime
     * expects NewProtRec for those.  We resolve NewProtRec here and use a
     * post-fixup pass (patch_newrec_for_active_objects) to redirect the
     * specific calls that precede CreateProcess (kernel 250). */
    init_sysfix(newProtRecSF, "newprot", "AosHeap", "NewProtRec", true);

    /* Future soft-float64 sysfixes (unused by ARM32 VFPv3 backend, for RV32IMAFC) */
    init_sysfix(f64addSF, "f64add", "Float64", "Add", true);
    init_sysfix(f64subSF, "f64sub", "Float64", "Sub", true);
    init_sysfix(f64mulSF, "f64mul", "Float64", "Mul", true);
    init_sysfix(f64divSF, "f64div", "Float64", "Div", true);
    init_sysfix(f64cmpSF, "f64cmp", "Float64", "Cmp", true);
    init_sysfix(f64cvtifSF, "f64cvtif", "Float64", "CvtIF", true);
    init_sysfix(f64cvtfiSF, "f64cvtfi", "Float64", "CvtFI", true);
    init_sysfix(f64negSF, "f64neg", "Float64", "Neg", true);
    init_sysfix(f64absSF, "f64abs", "Float64", "Abs", true);

    init_sysfix(CurProcSF, "", "", "", 0);
    init_sysfix(objectSF, "", "", "", 0);

    init_sysfix(commandSF, "command", "", "", 0);

    nofEntryPoints = 0;
    initPointList = NULL;
    memset(padding, 0, sizeof(padding));

}

/* Fixup helpers (operate on in-memory code/data arrays) */

static void put_dword(uint8_t *code, int32_t idx, int32_t value) {
    /* writes little-endian dword at code[idx] */
    code[idx + 0] = (uint8_t)(value & 0xFF);
    code[idx + 1] = (uint8_t)((value >> 8) & 0xFF);
    code[idx + 2] = (uint8_t)((value >> 16) & 0xFF);
    code[idx + 3] = (uint8_t)((value >> 24) & 0xFF);
}

static int32_t get_dword(const uint8_t *code, int32_t idx) {
    return (int32_t)((uint32_t)code[idx] | ((uint32_t)code[idx + 1] << 8) |
            ((uint32_t)code[idx + 2] << 16) | ((uint32_t)code[idx + 3] << 24));
}

/* Architecture-specific implementations */


static void i386_PatchFunctionCall(uint8_t *code, int32_t codeImgBase, int32_t link, int32_t target) {
    int32_t instr, nextlink, jmp;
    do {
        instr = get_dword(code, link);
        nextlink = msw(instr);
        jmp = get_dword(code, link - 1);
        if ((lsw(jmp) % 0x100) == 0xE8) {
            /* CALL rel32: target - (PC after instruction) */
            put_dword(code, link, target - (codeImgBase + link + 4));
        } else {
            /* absolute address (e.g. procedure variable assignment) */
            put_dword(code, link, target);
        }
        link = nextlink;
    } while (link != 0xFFFF);
}

static void i386_WriteCallInstruction(FILE *out, int32_t target, int32_t pc) {
    uint8_t buf[5];
    buf[0] = 0xE8; /* CALL rel32 */
    int32_t rel = target - (pc + 5);
    buf[1] = (uint8_t)(rel & 0xFF);
    buf[2] = (uint8_t)((rel >> 8) & 0xFF);
    buf[3] = (uint8_t)((rel >> 16) & 0xFF);
    buf[4] = (uint8_t)((rel >> 24) & 0xFF);
    write_bytes(out, buf, 5);
}

static void i386_EmitHaltSequence(FILE *out) {
    /* STI; NOP; JMP $-1 (infinite loop with interrupts enabled) */
    uint8_t tail[4] = {0xFB, 0x90, 0xEB, 0xFD};
    write_bytes(out, tail, sizeof(tail));
}

static int32_t i386_EmitStackPreamble(FILE *out, int32_t initial_sp, bool multiboot) {
    int32_t emitted = 0;

    /* MOV ESP, imm32 */
    uint8_t esp_code[5];
    esp_code[0] = 0xBC; /* opcode for MOV ESP, imm32 */
    esp_code[1] = (uint8_t)(initial_sp & 0xFF);
    esp_code[2] = (uint8_t)((initial_sp >> 8) & 0xFF);
    esp_code[3] = (uint8_t)((initial_sp >> 16) & 0xFF);
    esp_code[4] = (uint8_t)((initial_sp >> 24) & 0xFF);
    write_bytes(out, esp_code, 5);
    emitted += 5;

    if (multiboot) {
        /* PUSH EBX, Multiboot info pointer */
        write_u8(out, 0x53);
        emitted += 1;
     }

    return emitted;
}

static void i386_PatchImageHeader(FILE *out, int32_t base, int32_t entry,
                                  int32_t size, int32_t rs) {
    (void)rs; /* ramSize not used in i386 standard header */

    /* At file offset 0: E8 + rel32 (CALL to entry point) */
    seek_abs(out, 0);
    write_u8(out, 0xE8);
    write_i32_le(out, entry - (base + 5));

    seek_abs(out, 6);
    write_i32_le(out, base); /* LinkBase */

    seek_abs(out, 22);
    write_i32_le(out, base + size); /* HeapStart */

    seek_abs(out, 30);
    write_i32_le(out, 0); /* PatchSize */

    log_ln();
    log_puts("PatchHeaders:"); log_ln();
    log_puts("  link base: "); log_hex(base); log_ln();
    log_puts("  image size: "); log_hex(size); log_ln();
    log_puts("  heap start: "); log_hex(base + size); log_ln();
    log_puts("  entry point: "); log_hex(entry - (base + 5)); log_ln();
    log_ln();
}

static bool i386_PatchMultibootHeader(FILE *out, int32_t base, int32_t entry, int32_t size) {
    uint32_t magic = 0x1BADB002;
    uint32_t flags = 0x00010002; /* bit 16: raw binary, use provided addresses; bit 1: request memory info */
    uint32_t checksum = -(magic + flags);

    seek_abs(out, 0);

    write_u32_le(out, magic);
    write_u32_le(out, flags);
    write_u32_le(out, checksum);

    /* AOUT kludge addresses */
    uint32_t header_addr  = (uint32_t)base;
    uint32_t load_addr    = (uint32_t)base;
    uint32_t load_end_addr = (uint32_t)(base + size);
    uint32_t bss_end_addr  = (uint32_t)(base + size);
    uint32_t entry_addr   = (uint32_t)entry;

    write_u32_le(out, header_addr);
    write_u32_le(out, load_addr);
    write_u32_le(out, load_end_addr);
    write_u32_le(out, bss_end_addr);
    write_u32_le(out, entry_addr);

    log_ln();
    log_puts("PatchHeaders (Multiboot):"); log_ln();
    log_puts("  load_addr: "); log_hex((int32_t)load_addr); log_ln();
    log_puts("  entry_addr: "); log_hex((int32_t)entry_addr); log_ln();
    log_ln();

    return true;
}

static int32_t i386_EmitDebugLoop(FILE *out) {
    /* MOV EAX, 1; TEST EAX, EAX; JNZ -4 */
    uint8_t loop_code[9] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x75, 0xFC};
    write_bytes(out, loop_code, 9);
    return 9;
}


static void arm_PatchFunctionCall(uint8_t *code, int32_t codeImgBase, int32_t link, int32_t target) {
    /* ARM compiler stores the fixup chain in the low 24 bits of BL instructions
     * (and also MOVW instructions for procedure variable assignments).
     * Sentinel is 0xFFFFFF (24-bit all-ones), NOT the i386 sentinel 0xFFFF.
     * For small offsets (<0x8000): chain value = byte offset directly.
     * For large offsets (>=0x8000): chain value = ((offset - 0x10000) * 4) MOD 0x1000000,
     *   which means values >= 0x800000 encode negative 16-bit offsets.
     *
     * The instruction type is distinguished by bits [27:24]:
     *   0xB (BL)  -> patch as BL with relative offset
     *   0x3 (MOVW) -> patch MOVW+MOVT pair with absolute address
     *     (procedure variable assignment: vol.Proc := ImportedMod.Proc)
     */
    int safety = 100000;
    while (link >= 0 && --safety > 0) {
        int32_t instr = get_dword(code, link);
        /* Extract chain link from low 24 bits */
        int32_t imm24 = instr & 0x00FFFFFF;
        int32_t nextlink;
        if (imm24 == 0xFFFFFF) {
            /* Sentinel: end of chain */
            nextlink = -1;
        } else {
            /* Chain value is a word offset; convert to byte offset */
            nextlink = imm24 * 4;
        }

        uint32_t optype = ((uint32_t)instr >> 24) & 0xFF;
        if (optype == 0xE3) {
            /* MOVW instruction: procedure variable assignment.
             * Read MOVT at link+4 for Rd, then patch both with absolute address. */
            uint32_t movt = (uint32_t)get_dword(code, link + 4);
            uint32_t Rd = (movt >> 12) & 0xF;
            uint32_t addr = (uint32_t)target;
            uint32_t lo16 = addr & 0xFFFF;
            uint32_t hi16 = (addr >> 16) & 0xFFFF;
            uint32_t new_movw = 0xE3000000u | (Rd << 12) |
                                ((lo16 & 0xF000) << 4) | (lo16 & 0xFFF);
            uint32_t new_movt = 0xE3400000u | (Rd << 12) |
                                ((hi16 & 0xF000) << 4) | (hi16 & 0xFFF);
            put_dword(code, link, (int32_t)new_movw);
            put_dword(code, link + 4, (int32_t)new_movt);
        } else {
            /* BL instruction: patch with relative branch offset */
            int32_t offset = (target - (codeImgBase + link + 8)) >> 2;
            int32_t bl = (int32_t)0xEB000000u | (offset & 0x00FFFFFF);
            put_dword(code, link, bl);
        }

        link = nextlink;
    }
}

static void arm_WriteCallInstruction(FILE *out, int32_t target, int32_t pc) {
    /* ARM BL instruction: 0xEB000000 | offset[23:0] */
    int32_t offset = (target - (pc + 8)) >> 2;
    int32_t bl = (int32_t)0xEB000000u | (offset & 0x00FFFFFF);
    write_i32_le(out, bl);
}

static void arm_EmitHaltSequence(FILE *out) {
    /* CPSIE i; WFI; B . (infinite loop) */
    write_i32_le(out, (int32_t)0xF1080080u); /* CPSIE i */
    write_i32_le(out, (int32_t)0xE320F003u); /* WFI */
    write_i32_le(out, (int32_t)0xEAFFFFFEu); /* B . (branch to self) */
}

static int32_t arm_EmitStackPreamble(FILE *out, int32_t initial_sp, bool multiboot) {
    /* MOV SP, #(initial_sp & 0xFFFF) , lower 16 bits via MOVW
     * MOVT SP, #(initial_sp >> 16)   , upper 16 bits
     * ARM encoding for MOVW Rd, #imm16: 0xE30D0000 | (imm4 << 16) | (Rd << 12) | imm12
     *   where imm16 = (imm4 << 12) | imm12, Rd = 13 (SP)
     * ARM encoding for MOVT Rd, #imm16: 0xE34D0000 | (imm4 << 16) | (Rd << 12) | imm12 */
    int32_t emitted = 0;

    /* Optional HYP -> SVC mode switch (--hyp-to-svc).
     * On RPi 2/3, the GPU bootloader (and QEMU 10.x) starts ARM cores
     * in HYP mode (EL2).  Some code (e.g. OP2 ARRAY OF CHAR comparisons)
     * behaves differently in HYP mode.  This sequence drops to SVC mode.
     */
    if (hypToSvc) {
        write_i32_le(out, (int32_t)0xE10F0000u);  /* MRS r0, CPSR */
        write_i32_le(out, (int32_t)0xE200001Fu);  /* AND r0, r0, #0x1F */
        write_i32_le(out, (int32_t)0xE350001Au);  /* CMP r0, #0x1A */
        write_i32_le(out, (int32_t)0x1A000006u);  /* BNE not_hyp (+6 instr, skip to after ERET) */
        write_i32_le(out, (int32_t)0xE10F0000u);  /* MRS r0, CPSR */
        write_i32_le(out, (int32_t)0xE3C0001Fu);  /* BIC r0, r0, #0x1F */
        write_i32_le(out, (int32_t)0xE3800013u);  /* ORR r0, r0, #0x13 */
        write_i32_le(out, (int32_t)0xE16FF000u);  /* MSR SPSR_cxsf, r0 */
        write_i32_le(out, (int32_t)0xE28F0004u);  /* ADD r0, pc, #4 */
        write_i32_le(out, (int32_t)0xE12EF300u);  /* MSR ELR_hyp, r0 */
        write_i32_le(out, (int32_t)0xE160006Eu);  /* ERET */
        /* not_hyp: */
        emitted += 44;
    }

    /* Optional core parking (--core-parking).
     * On raspi2b/raspi3b, all 4 cores start executing.  Only core 0
     * should run the init code; the others must spin.
     */
    if (coreParking) {
        write_i32_le(out, (int32_t)0xEE100FB0u);  /* MRC p15, 0, r0, c0, c0, 5 */
        write_i32_le(out, (int32_t)0xE2100003u);  /* ANDS r0, r0, #3 */
        write_i32_le(out, (int32_t)0x0A000001u);  /* BEQ skip (+2 instructions) */
        write_i32_le(out, (int32_t)0xE320F002u);  /* WFE */
        write_i32_le(out, (int32_t)0xEAFFFFFEu);  /* B wfe_loop (self) */
        emitted += 20;
    }

    /* Enable VFP/NEON coprocessor (CP10 + CP11) before any VFP instructions.
     * Required on ARMv7, without this, VFP instructions cause undefined instruction exceptions.
     */
    write_i32_le(out, (int32_t)0xEE110F50u);  /* MRC p15, 0, r0, c1, c0, 2 */
    write_i32_le(out, (int32_t)0xE380060Fu);  /* ORR r0, r0, #0x00F00000 */
    write_i32_le(out, (int32_t)0xEE010F50u);  /* MCR p15, 0, r0, c1, c0, 2 */
    write_i32_le(out, (int32_t)0xF57FF06Fu);  /* ISB */
    write_i32_le(out, (int32_t)0xE3A00101u);  /* MOV r0, #0x40000000 (1 rotated right by 2) */
    write_i32_le(out, (int32_t)0xEEE80A10u);  /* VMSR FPEXC, r0 */
    emitted += 24;

    uint32_t lo16 = (uint32_t)initial_sp & 0xFFFF;
    uint32_t hi16 = ((uint32_t)initial_sp >> 16) & 0xFFFF;

    /* MOVW SP, #lo16 */
    uint32_t movw = 0xE300D000u | ((lo16 & 0xF000) << 4) | (lo16 & 0x0FFF);
    write_i32_le(out, (int32_t)movw);

    /* MOVT SP, #hi16 */
    uint32_t movt = 0xE340D000u | ((hi16 & 0xF000) << 4) | (hi16 & 0x0FFF);
    write_i32_le(out, (int32_t)movt);
    emitted += 8;

    if (multiboot) {
        /* PUSH {R2}, boot info / device tree pointer
         * STMDB SP!, {R2} = 0xE92D0004 */
        write_i32_le(out, (int32_t)0xE92D0004u);
        emitted += 4;
    }

    return emitted;
}

static void arm_PatchImageHeader(FILE *out, int32_t base, int32_t entry,
                                 int32_t size, int32_t rs) {
    /* ARM header layout:
     * offset  0: B <entry> (branch to entry point)
     * offset  4: LinkBase
     * offset  8: HeapStart
     * offset 12: ImageSize
     * offset 16: RAMSize (optional) */

    /* ARM B instruction: 0xEA000000 | offset[23:0] */
    int32_t branch_offset = (entry - (base + 8)) >> 2;
    int32_t branch = (int32_t)0xEA000000u | (branch_offset & 0x00FFFFFF);

    seek_abs(out, 0);
    write_i32_le(out, branch);    /* B <entry> */

    seek_abs(out, 4);
    write_i32_le(out, base);      /* LinkBase */

    seek_abs(out, 8);
    write_i32_le(out, base + size); /* HeapStart */

    seek_abs(out, 12);
    write_i32_le(out, size);      /* ImageSize */

    if (rs > 0) {
        seek_abs(out, 16);
        write_i32_le(out, rs);    /* RAMSize */
    }

    log_ln();
    log_puts("PatchHeaders (ARM):"); log_ln();
    log_puts("  link base: "); log_hex(base); log_ln();
    log_puts("  image size: "); log_hex(size); log_ln();
    log_puts("  heap start: "); log_hex(base + size); log_ln();
    log_puts("  entry point: "); log_hex(entry); log_ln();
    if (rs > 0) {
        log_puts("  ram size: "); log_hex(rs); log_ln();
    }
    log_ln();
}

static bool arm_PatchMultibootHeader(FILE *out, int32_t base, int32_t entry, int32_t size) {
    (void)out; (void)base; (void)entry; (void)size;
    return false; /* Multiboot is not supported on ARM */
}

/* Encode a 32-bit value as an ARM rotated immediate (imm12).
 * ARM data-processing immediate: operand2 = (rotate4 << 8) | imm8,
 * decoded value = ROR(imm8, rotate4 * 2).
 * Returns the 12-bit encoded value, or -1 if not representable. */
static int32_t arm_encode_imm12(uint32_t val) {
    if (val == 0) return 0;
    for (int rot = 0; rot < 16; rot++) {
        /* Rotate val LEFT by rot*2 to undo the ROR decoding */
        int shift = rot * 2;
        uint32_t test;
        if (shift == 0) {
            test = val;
        } else {
            test = (val << shift) | (val >> (32 - shift));
        }
        if (test <= 0xFF) {
            return (rot << 8) | (int32_t)test;
        }
    }
    return -1;
}

/* Decode an ARM rotated immediate (imm12) to its 32-bit value.
 * imm12 = (rotate4 << 8) | imm8, value = ROR(imm8, rotate4 * 2). */
static uint32_t arm_decode_imm12(uint32_t imm12) {
    uint32_t rot = (imm12 >> 8) & 0xF;
    uint32_t imm8 = imm12 & 0xFF;
    if (rot == 0) return imm8;
    uint32_t shift = rot * 2;
    return (imm8 >> shift) | (imm8 << (32 - shift));
}

/* ARM-specific VarConsLink data fixup.
 *
 * The fixup location contains a full 32-bit ARM instruction (e.g.
 * ADD/SUB Rd, PC, #imm or LDR Rd, [PC, #off]).  The linker must:
 *   1.  Decode the instruction to extract the embedded data offset.
 *   2.  Compute the absolute target address (data_offset + fixval).
 *   3.  Compute the PC-relative offset (target - (codeBase + off + 8)).
 *   4.  Re-encode the instruction with the correct PC-relative offset,
 *       choosing ADD vs SUB depending on sign.
 *
 */
static void arm_fixup_data_at(uint8_t *code, int32_t off,
                              int32_t codeBase, int32_t fixval) {
    uint32_t instr = (uint32_t)get_dword(code, off);
    uint32_t bits27_20 = (instr >> 20) & 0xFF;

    if (bits27_20 == 0x30) {
        /* MOVW (move wide, 16-bit immediate)
         * Encoding: cond[31:28] 0011_0000 imm4[19:16] Rd[15:12] imm12[11:0]
         * The compiler emits MOVW+MOVT pairs for absolute data references.
         * MOVW is at 'off', MOVT is at 'off+4'.
         * Extract the 32-bit data offset, add fixval, write back. */
        uint32_t Rd = (instr >> 12) & 0xF;
        uint32_t lo16 = ((instr >> 4) & 0xF000) | (instr & 0xFFF);

        /* Read the MOVT at off+4 */
        uint32_t instr2 = (uint32_t)get_dword(code, off + 4);
        uint32_t hi16 = ((instr2 >> 4) & 0xF000) | (instr2 & 0xFFF);

        /* Original data offset (32-bit) */
        uint32_t data_offset = (hi16 << 16) | lo16;

        /* Add fixval to get absolute address */
        uint32_t abs_addr = data_offset + (uint32_t)fixval;

        /* Write back patched MOVW (lower 16 bits) */
        uint32_t new_lo16 = abs_addr & 0xFFFF;
        uint32_t new_movw = 0xE3000000u | (Rd << 12) |
                            ((new_lo16 & 0xF000) << 4) | (new_lo16 & 0xFFF);
        put_dword(code, off, (int32_t)new_movw);

        /* Write back patched MOVT (upper 16 bits) */
        uint32_t new_hi16 = (abs_addr >> 16) & 0xFFFF;
        uint32_t new_movt = 0xE3400000u | (Rd << 12) |
                            ((new_hi16 & 0xF000) << 4) | (new_hi16 & 0xFFF);
        put_dword(code, off + 4, (int32_t)new_movt);

    } else if (((instr >> 25) & 0x7) == 1) {
        /* Data-processing immediate (I=1)
         * cond[31:28] 00 1 opcode[24:21] S[20] Rn[19:16] Rd[15:12] imm12[11:0]
         * Legacy path for old-style ADD/SUB Rd, PC, #imm data refs */
        uint32_t Rd   = (instr >> 12) & 0xF;
        uint32_t imm12 = instr & 0xFFF;
        uint32_t data_offset = arm_decode_imm12(imm12);

        /* Absolute target address */
        int32_t target = (int32_t)data_offset + fixval;

        /* PC at this instruction (ARM pipeline: PC = addr + 8) */
        int32_t pc  = codeBase + off + 8;
        int32_t rel = target - pc;

        uint32_t opcode;   /* ADD = 4, SUB = 2 */
        uint32_t abs_rel;
        if (rel >= 0) {
            opcode  = 4;  /* ADD */
            abs_rel = (uint32_t)rel;
        } else {
            opcode  = 2;  /* SUB */
            abs_rel = (uint32_t)(-rel);
        }

        int32_t enc = arm_encode_imm12(abs_rel);
        if (enc < 0) {
            char buf[128];
            snprintf(buf, sizeof(buf),
                "ARM data fixup: offset %d (0x%X) not encodable as "
                "rotated immediate", rel, abs_rel);
            halt_msg(buf);
        }

        /* cond=AL, data-proc imm, opcode, S=0, Rn=PC, Rd, imm12 */
        uint32_t new_instr = 0xE2000000u | (opcode << 21) |
                             (0xFu << 16) | (Rd << 12) | (uint32_t)enc;
        put_dword(code, off, (int32_t)new_instr);

    } else if (((instr >> 26) & 0x3) == 1 && ((instr >> 25) & 1) == 0) {
        /* LDR/STR immediate offset (I=0)
         * cond[31:28] 01 0 P[24] U[23] B[22] W[21] L[20]
         * Rn[19:16] Rd[15:12] offset12[11:0] */
        uint32_t offset12 = instr & 0xFFF;
        uint32_t U = (instr >> 23) & 1;
        int32_t signed_off = U ? (int32_t)offset12 : -(int32_t)offset12;

        int32_t target = signed_off + fixval;
        int32_t pc  = codeBase + off + 8;
        int32_t rel = target - pc;

        uint32_t new_U;
        uint32_t abs_rel;
        if (rel >= 0) {
            new_U   = 1;
            abs_rel = (uint32_t)rel;
        } else {
            new_U   = 0;
            abs_rel = (uint32_t)(-rel);
        }

        if (abs_rel >= 0x1000) {
            halt_msg("ARM data fixup: LDR/STR PC-relative offset too large");
        }

        /* Reconstruct keeping cond, P, B, W, L; update U, Rn=PC, offset */
        uint32_t cond = (instr >> 28) & 0xF;
        uint32_t P    = (instr >> 24) & 1;
        uint32_t B    = (instr >> 22) & 1;
        uint32_t W    = (instr >> 21) & 1;
        uint32_t L    = (instr >> 20) & 1;
        uint32_t Rd   = (instr >> 12) & 0xF;

        uint32_t new_instr = (cond << 28) | (1u << 26) |
                             (P << 24) | (new_U << 23) | (B << 22) |
                             (W << 21) | (L << 20) |
                             (0xFu << 16) | (Rd << 12) | (abs_rel & 0xFFF);
        put_dword(code, off, (int32_t)new_instr);

    } else {
        /* Raw 32-bit literal (e.g. from inline-assembly PutWordAt),
         * treat like i386: add fixval directly. */
        put_dword(code, off, (int32_t)(instr + (uint32_t)fixval));
    }
}

static int32_t arm_EmitDebugLoop(FILE *out) {
    /* MOV r3, #1     = 0xE3A03001
     * loop:
     * CMP r3, #0     = 0xE3530000
     * BNE loop       = 0x1AFFFFFD (branch -12 bytes relative to PC)
     */
    write_i32_le(out, (int32_t)0xE3A03001u);
    write_i32_le(out, (int32_t)0xE3530000u);
    write_i32_le(out, (int32_t)0x1AFFFFFDu);
    return 12;
}


/* RV32-specific VarConsLink data fixup.
 *
 * Similar to ARM.
 *
 */
static void rv32_fixup_data_at(uint8_t *code, int32_t off, int32_t fixval) {
    uint32_t instr1 = (uint32_t)get_dword(code, off);
    uint32_t instr2 = (uint32_t)get_dword(code, off + 4);

    /* RV32 Compiler emits:
     * LUI  rd, upper20  (opcode 0x37)
     * ADDI rd, rd, lower12 (opcode 0x13) or LW/SW
     */
    if ((instr1 & 0x7F) == 0x37) {
        /* 1. Decode original absolute address */
        uint32_t upper20 = instr1 & 0xFFFFF000u;
        int32_t lower12 = (int32_t)instr2 >> 20; /* Arithmetic shift to sign-extend */
        int32_t abs_addr = (int32_t)upper20 + lower12;

        /* 2. Add the fixup value (module base or static base) */
        abs_addr += fixval;

        /* 3. Re-encode into LUI and ADDI/LW/SW */
        int32_t new_lower12 = ((int32_t)(abs_addr << 20)) >> 20; /* sign-extend */
        uint32_t new_upper20 = ((uint32_t)abs_addr - (uint32_t)new_lower12) & 0xFFFFF000u;

        uint32_t new_instr1 = (instr1 & 0x00000FFFu) | new_upper20;
        uint32_t new_instr2 = (instr2 & 0x000FFFFFu) | (((uint32_t)new_lower12 & 0xFFF) << 20);

        put_dword(code, off, (int32_t)new_instr1);
        put_dword(code, off + 4, (int32_t)new_instr2);
    } else {
        /* Fallback for raw constant table entries (e.g., Case Tables) */
        put_dword(code, off, (int32_t)(instr1 + (uint32_t)fixval));
    }
}

/* Encode a RISC-V J-type immediate (for JAL).
 * The 21-bit signed offset is encoded as: imm[20|10:1|11|19:12] in bits [31:12]. */
static uint32_t rv32_encode_j_imm(int32_t offset) {
    uint32_t u = (uint32_t)offset;
    return ((u & 0x100000) << 11) |  /* imm[20] -> bit 31 */
           ((u & 0x0007FE) << 20) |  /* imm[10:1] -> bits 30:21 */
           ((u & 0x000800) << 9)  |  /* imm[11] -> bit 20 */
           (u & 0x0FF000);           /* imm[19:12] -> bits 19:12 */
}

static int32_t rv32_decode_j_imm(uint32_t instr) {
    /* Decode J-type immediate from JAL instruction.
     * Encoding: instr[31]=imm[20], instr[30:21]=imm[10:1],
     *           instr[20]=imm[11], instr[19:12]=imm[19:12] */
    uint32_t b20   = (instr >> 31) & 1;          /* imm[20] */
    uint32_t b10_1 = (instr >> 21) & 0x3FF;      /* imm[10:1] */
    uint32_t b11   = (instr >> 20) & 1;           /* imm[11] */
    uint32_t b19_12= (instr >> 12) & 0xFF;        /* imm[19:12] */
    uint32_t imm = (b20 << 20) | (b19_12 << 12) | (b11 << 11) | (b10_1 << 1);
    /* Sign-extend from bit 20 */
    if (b20) imm |= 0xFFE00000u;
    return (int32_t)imm;
}

static void rv32_PatchFunctionCall(uint8_t *code, int32_t codeImgBase, int32_t link, int32_t target) {
    /* The compiler's AddLink stores the fixup chain as a raw 20-bit value in
     * bits [31:12] of the JAL instruction (NOT J-type encoded).
     * Chain values:
     *   0xFFFFF = sentinel (end of chain)
     *   < 0x80000 = small offset: byte_offset = chainVal * 4
     *   >= 0x80000 = large offset: sign-extend 20-bit, byte_offset = signed * 4 + 0x10000 */
    while (link >= 0) {
        uint32_t instr = (uint32_t)get_dword(code, link);
        /* Extract raw 20-bit chain value from bits [31:12] */
        uint32_t chainVal = (instr >> 12) & 0xFFFFF;
        int32_t nextlink;
        if (chainVal == 0xFFFFF) {
            /* Sentinel: end of chain */
            nextlink = -1;
        } else if (chainVal >= 0x80000) {
            /* Large offset: sign-extend 20-bit and decode */
            int32_t signed20 = (int32_t)(chainVal | 0xFFF00000u);
            nextlink = signed20 * 4 + 0x10000;
        } else {
            /* Small offset: chainVal * 4 = byte offset */
            nextlink = (int32_t)(chainVal * 4);
        }
        /* JAL ra, offset: encode actual branch using J-type encoding */
        int32_t offset = target - (codeImgBase + link);
        uint32_t jal = 0x000000EFu | rv32_encode_j_imm(offset);
        put_dword(code, link, (int32_t)jal);
        link = nextlink;
    }
}

static void rv32_WriteCallInstruction(FILE *out, int32_t target, int32_t pc) {
    /* JAL ra, offset */
    int32_t offset = target - pc;
    uint32_t jal = 0x000000EFu | rv32_encode_j_imm(offset);
    write_i32_le(out, (int32_t)jal);
}

static void rv32_EmitHaltSequence(FILE *out) {
    /* WFI: 0x10500073 */
    write_i32_le(out, (int32_t)0x10500073u);
    /* J . (JAL x0, 0, jump to self): offset=0, rd=0 -> opcode 0x6F */
    write_i32_le(out, (int32_t)0x0000006Fu);
}

static int32_t rv32_EmitStackPreamble(FILE *out, int32_t initial_sp, bool multiboot) {
    /* LUI sp, upper20  (sp = x2, so rd=2)
     * ADDI sp, sp, lower12
     *
     * LUI: imm[31:12] | rd | 0110111
     * ADDI: imm[11:0] | rs1 | 000 | rd | 0010011 */
    int32_t emitted = 0;
    uint32_t addr = (uint32_t)initial_sp;

    /* Split into upper 20 and lower 12 bits.
     * If lower12 is negative (bit 11 set), add 1 to upper to compensate. */
    int32_t lower12 = ((int32_t)(addr << 20)) >> 20; /* sign-extend low 12 bits */
    uint32_t upper20 = (addr - (uint32_t)lower12) & 0xFFFFF000u;

    /* LUI x2, upper20 */
    uint32_t lui = upper20 | (2 << 7) | 0x37;
    write_i32_le(out, (int32_t)lui);

    /* ADDI x2, x2, lower12 */
    uint32_t addi = ((uint32_t)lower12 << 20) | (2 << 15) | (0 << 12) | (2 << 7) | 0x13;
    write_i32_le(out, (int32_t)addi);
    emitted += 8;

    if (multiboot) {
        /* Push A1 (x11) onto stack, boot info / device tree pointer
         * ADDI sp, sp, -4 : 0xFFC10113
         * SW   a1, 0(sp)  : 0x00B12023 */
        write_i32_le(out, (int32_t)0xFFC10113u); /* ADDI sp, sp, -4 */
        write_i32_le(out, (int32_t)0x00B12023u); /* SW a1, 0(sp) */
        emitted += 8;
    }

    return emitted;
}

static void rv32_PatchImageHeader(FILE *out, int32_t base, int32_t entry,
                                  int32_t size, int32_t rs) {
    /* RV32 header layout (same structure as ARM):
     * offset  0: JAL x0, <entry> (unconditional jump to entry point)
     * offset  4: LinkBase
     * offset  8: HeapStart
     * offset 12: ImageSize
     * offset 16: RAMSize (optional) */

    int32_t offset = entry - base;
    uint32_t jal = 0x0000006Fu | rv32_encode_j_imm(offset); /* JAL x0 */

    seek_abs(out, 0);
    write_i32_le(out, (int32_t)jal); /* JAL x0, <entry> */

    seek_abs(out, 4);
    write_i32_le(out, base);         /* LinkBase */

    seek_abs(out, 8);
    write_i32_le(out, base + size);  /* HeapStart */

    seek_abs(out, 12);
    write_i32_le(out, size);         /* ImageSize */

    if (rs > 0) {
        seek_abs(out, 16);
        write_i32_le(out, rs);       /* RAMSize */
    }

    log_ln();
    log_puts("PatchHeaders (RV32):"); log_ln();
    log_puts("  link base: "); log_hex(base); log_ln();
    log_puts("  image size: "); log_hex(size); log_ln();
    log_puts("  heap start: "); log_hex(base + size); log_ln();
    log_puts("  entry point: "); log_hex(entry); log_ln();
    if (rs > 0) {
        log_puts("  ram size: "); log_hex(rs); log_ln();
    }
    log_ln();
}

static bool rv32_PatchMultibootHeader(FILE *out, int32_t base, int32_t entry, int32_t size) {
    (void)out; (void)base; (void)entry; (void)size;
    return false; /* Multiboot is not supported on RISC-V */
}

static int32_t rv32_EmitDebugLoop(FILE *out) {
    /* ADDI x5, x0, 1  = 0x00100293
     * loop:
     * BNE x5, x0, 0   = 0x00029063 (branch to self)
     */
    write_i32_le(out, (int32_t)0x00100293u);
    write_i32_le(out, (int32_t)0x00029063u);
    return 8;
}

/* ArchOps table instances */

static const ArchOps arch_i386 = {
    .name               = "i386",
    .call_instr_size    = 5,    /* E8 + rel32 */
    .halt_seq_size      = 4,    /* STI; NOP; JMP $-1 */
    .PatchFunctionCall  = i386_PatchFunctionCall,
    .WriteCallInstruction = i386_WriteCallInstruction,
    .EmitHaltSequence   = i386_EmitHaltSequence,
    .EmitStackPreamble  = i386_EmitStackPreamble,
    .PatchImageHeader   = i386_PatchImageHeader,
    .PatchMultibootHeader = i386_PatchMultibootHeader,
    .debug_loop_size    = 9,
    .EmitDebugLoop      = i386_EmitDebugLoop,
};

static const ArchOps arch_arm32 = {
    .name               = "arm32",
    .call_instr_size    = 4,    /* ARM BL */
    .halt_seq_size      = 12,   /* CPSIE i; WFI; B . */
    .PatchFunctionCall  = arm_PatchFunctionCall,
    .WriteCallInstruction = arm_WriteCallInstruction,
    .EmitHaltSequence   = arm_EmitHaltSequence,
    .EmitStackPreamble  = arm_EmitStackPreamble,
    .PatchImageHeader   = arm_PatchImageHeader,
    .PatchMultibootHeader = arm_PatchMultibootHeader,
    .debug_loop_size    = 12,
    .EmitDebugLoop      = arm_EmitDebugLoop,
};

static const ArchOps arch_rv32 = {
    .name               = "rv32",
    .call_instr_size    = 4,    /* RV32 JAL ra */
    .halt_seq_size      = 8,    /* WFI; J . */
    .PatchFunctionCall  = rv32_PatchFunctionCall,
    .WriteCallInstruction = rv32_WriteCallInstruction,
    .EmitHaltSequence   = rv32_EmitHaltSequence,
    .EmitStackPreamble  = rv32_EmitStackPreamble,
    .PatchImageHeader   = rv32_PatchImageHeader,
    .PatchMultibootHeader = rv32_PatchMultibootHeader,
    .debug_loop_size    = 8,
    .EmitDebugLoop      = rv32_EmitDebugLoop,
};

/* Generic fixup wrappers (delegate to arch) */

static void fixup_call(uint8_t *code, int32_t codeImgBase, int32_t link, int32_t target) {
    arch->PatchFunctionCall(code, codeImgBase, link, target);
}

static void fixup_var(uint8_t *code, DataLinkEntry *dataLinks, int32_t linkIndex,
                      int32_t fixval, int32_t codeBase) {
    int16_t nofFixups = dataLinks[linkIndex].nofFixups;
    for (int32_t i = 0; i < nofFixups; i++) {
        int32_t off = (int32_t)dataLinks[linkIndex].offset[i];
        if (arch == &arch_arm32) {
            arm_fixup_data_at(code, off, codeBase, fixval);
        } else if (arch == &arch_rv32) {
            rv32_fixup_data_at(code, off, fixval); 
        } else {
            int32_t val = get_dword(code, off);
            put_dword(code, off, val + fixval);
        }
    }
}

static void fix_data_links(Module *m, DataLinkEntry *dataLinks) {
    /* global variables */
    uint8_t *codebase = m->code;
    int16_t modNo = (int16_t)dataLinks[0].mod;
    int16_t nofFixups = dataLinks[0].nofFixups;
    if (modNo == 0) {
        for (int32_t i = 0; i < nofFixups; i++) {
            int32_t off = (int32_t)dataLinks[0].offset[i];
            if (arch == &arch_arm32) {
                arm_fixup_data_at(codebase, off, m->codeBase, m->sb);
            } else {
                int32_t val = get_dword(codebase, off);
                put_dword(codebase, off, val + m->sb);
            }
        }
    }
}

static void fix_entry(Module *m) {
    int32_t e = m->codeBase;
    for (int32_t i = 0; i < m->nofEntries; i++) m->entries[i] += (uint32_t)e;
}

static void fix_cmd(Module *m) {
    int32_t e = m->codeBase;
    for (int32_t i = 0; i < m->nofCmds; i++) m->cmds[i].adr += e;
}

static void fix_ptr(Module *m) {
    int32_t e = m->sb;
    if (strcmp(m->name, "AosHeap") == 0) {
        log_puts("AosHeap ptrTab (before fix, sb="); log_hex(e); log_puts("):\n");
        for (int32_t i = 0; i < m->nofPtrs; i++) {
            log_puts("  ptr["); log_int(i); log_puts("] = "); log_int(m->ptrTab[i]); log_ln();
        }
    }
    for (int32_t i = 0; i < m->nofPtrs; i++) m->ptrTab[i] += e;
}

/* Map link table entry codes to SysFix indices.
 * Entry 253 -> newSF (0), 252 -> sysnewSF (1), ..., 246 -> UnlockSF (7),
 * 245 -> divmodSF (8), 244 -> f64addSF (17), ..., 236 -> f64absSF (25). */
static int32_t sysfix_from_entry(uint8_t entry) {
    if (entry >= 246) return 253 - (int32_t)entry;  /* 253->0 .. 246->7 */
    if (entry == 245) return divmodSF;               /* 245->8 */
    if (entry >= 236 && entry <= 244) return f64addSF + (244 - (int32_t)entry); /* 244->17 .. 236->25 */
    return -1; /* unknown */
}

static void fixup_links(Module *m, LinkEntry *linkTab, int32_t nofLinks, DataLinkEntry *dataLinks) {
    uint8_t *codebase = m->code;
    /* database is address of SB; here we model as data pointer + dataSize */
    uint8_t *database = m->data + m->dataSize;

    for (int32_t i = 0; i < nofLinks; i++) {
        if (linkTab[i].mod == 0) {
            uint8_t entry = linkTab[i].entry;
            switch (entry) {
            case 255: {
                /* case table fixup in constant area */
                uint16_t offs = linkTab[i].link;
                while (offs != 0xFFFF) {
                    int32_t val = get_dword(database, offs);
                    put_dword(database, offs, m->codeBase + lsw(val));
                    offs = (uint16_t)msw(val);
                }
                break;
            }
            case 254: {
                /* local procedure variable assignment.
                 *
                 * i386: code[offs] is a raw 32-bit value where
                 *   lsw = entry index, msw = next chain link (0xFFFF = end).
                 *
                 * ARM32: the compiler emits MOVW+MOVT pairs.  AddLink overwrites
                 *   the MOVW's low 24 bits with the chain link (same format as BL
                 *   chains: 0xFFFFFF = sentinel, otherwise byte offset).
                 *   The entry index is stored in the MOVT's imm16 at offs+4.
                 *   The MOVT also carries Rd in bits[15:12].
                 */
                if (arch == &arch_arm32) {
                    /* ARM chain walk: low 24 bits of MOVW encode the chain */
                    int32_t link = (int32_t)linkTab[i].link;
                    while (link >= 0) {
                        uint32_t movw = (uint32_t)get_dword(codebase, link);
                        uint32_t movt = (uint32_t)get_dword(codebase, link + 4);

                        /* Extract chain link from low 24 bits of MOVW
                         * (same encoding as arm_PatchFunctionCall) */
                        uint32_t imm24 = movw & 0x00FFFFFF;
                        int32_t nextlink;
                        if (imm24 == 0xFFFFFF) {
                            nextlink = -1;  /* sentinel: end of chain */
                        } else {
                            /* Chain value is a word offset; convert to byte offset */
                            nextlink = (int32_t)(imm24 * 4);
                        }

                        /* Read entry index from MOVT imm16:
                         * MOVT encoding: cond 0011_0100 imm4[19:16] Rd[15:12] imm12[11:0]
                         * imm16 = (imm4 << 12) | imm12 */
                        uint32_t Rd = (movt >> 12) & 0xF;
                        uint32_t entry_idx = ((movt >> 4) & 0xF000) | (movt & 0xFFF);

                        if ((int32_t)entry_idx >= m->nofEntries) {
                            char buf[128];
                            snprintf(buf, sizeof(buf),
                                "ARM entry254: entry index %u out of range [0..%d) in %s at offset %d",
                                entry_idx, m->nofEntries, m->name, link);
                            halt_msg(buf);
                        }

                        /* Patch MOVW+MOVT with absolute procedure address */
                        uint32_t addr = (uint32_t)m->entries[entry_idx];
                        uint32_t lo16 = addr & 0xFFFF;
                        uint32_t hi16 = (addr >> 16) & 0xFFFF;
                        uint32_t new_movw = 0xE3000000u | (Rd << 12) |
                                            ((lo16 & 0xF000) << 4) | (lo16 & 0xFFF);
                        uint32_t new_movt = 0xE3400000u | (Rd << 12) |
                                            ((hi16 & 0xF000) << 4) | (hi16 & 0xFFF);
                        put_dword(codebase, link, (int32_t)new_movw);
                        put_dword(codebase, link + 4, (int32_t)new_movt);

                        link = nextlink;
                    }
                } else if (arch == &arch_rv32) {
                    /* RV32 Procedure variable assignment */
                    int32_t link = (int32_t)linkTab[i].link;
                    while (link >= 0) {
                        uint32_t instr1 = (uint32_t)get_dword(codebase, link);
                        int32_t nextlink;
                        
                        /* Same link extraction as rv32_PatchFunctionCall */
                        uint32_t chainVal = (instr1 >> 12) & 0xFFFFF;
                        if (chainVal == 0xFFFFF) nextlink = -1;
                        else if (chainVal >= 0x80000) nextlink = ((int32_t)(chainVal | 0xFFF00000u)) * 4 + 0x10000;
                        else nextlink = chainVal * 4;

                        /* Target address is the local entry point */
                        uint32_t instr2 = (uint32_t)get_dword(codebase, link + 4);
                        /* The compiler must store the Entry Index in the lower 12 bits of ADDI */
                        uint32_t entry_idx = (instr2 >> 20) & 0xFFF;
                        
                        /* Patch LUI/ADDI with absolute procedure address */
                        rv32_fixup_data_at(codebase, link, (int32_t)m->entries[entry_idx]);
                        link = nextlink;
                    }
                } else {
                    /* i386 / generic: lsw/msw chain */
                    uint16_t offs = linkTab[i].link;
                    while (offs != 0xFFFF) {
                        int32_t val = get_dword(codebase, offs);
                        put_dword(codebase, offs, (int32_t)m->entries[lsw(val)]);
                        offs = (uint16_t)msw(val);
                    }
                }
                break;
            }
            case 253: case 252: case 251: case 250:
            case 249: case 248: case 247: case 246:
            case 245:
            case 244: case 243: case 242: case 241:
            case 240: case 239: case 238: case 237: case 236: {
                /* SysFix call fixups: newSF through UnlockSF, divmodSF, f64*SF */
                int32_t sfIdx = sysfix_from_entry(entry);
                sysfix_warning(sfIdx);
                fixup_call(codebase, m->codeBase, linkTab[i].link, SysFix[sfIdx].adr);
                break;
            }
            default: {
                char buf[128];
                snprintf(buf, sizeof(buf), "Unknown fixup entry %u", (unsigned)entry);
                halt_msg(buf);
            }
            }
        } else {
            /* imported procedure fixups are expected to be handled via ReadUse/CheckUseBlock */
            halt_msg("Unexpected imported-procedure fixup in link table");
        }
    }

    (void)dataLinks;
}

/* PROVISORIC: OP2 v2.3.7 generates kernel call 253 (NewRec) for ALL NEW
 * operations, including protected/active objects.  The AOS runtime expects
 * NewProtRec for those.  After all fixups are applied, scan the module's
 * code for the pattern CALL NewRec ... CALL CreateProcess and redirect
 * the NewRec call to NewProtRec.  (i386 only for now.) */
static void patch_newrec_for_active_objects(Module *m) {
    if (arch != &arch_i386) return;
    if (SysFix[newProtRecSF].adr == 0 || SysFix[StartSF].adr == 0 ||
        SysFix[newSF].adr == 0)
        return;

    uint8_t *code = m->code;
    int32_t codeSize = m->codeSize;
    int32_t newRecAddr = SysFix[newSF].adr;
    int32_t createAddr = SysFix[StartSF].adr;
    int32_t newProtAddr = SysFix[newProtRecSF].adr;
    int nrCount = 0, cpCount = 0;

    for (int32_t i = 0; i + 5 <= codeSize; i++) {
        if (code[i] != 0xE8) continue;
        int32_t rel = get_dword(code, i + 1);
        int32_t target = m->codeBase + i + 5 + rel;
        if (target == newRecAddr) nrCount++;
        if (target == createAddr) cpCount++;
        if (target != newRecAddr) continue;

        /* Found CALL NewRec at code offset i.  Scan forward up to 100 bytes
         * for CALL CreateProcess. */
        for (int32_t j = i + 5; j + 5 <= codeSize && j < i + 100; j++) {
            if (code[j] != 0xE8) continue;
            int32_t rel2 = get_dword(code, j + 1);
            int32_t target2 = m->codeBase + j + 5 + rel2;
            if (target2 == createAddr) {
                /* Patch NewRec -> NewProtRec */
                int32_t newRel = newProtAddr - (m->codeBase + i + 5);
                put_dword(code, i + 1, newRel);
                log_puts("  Patched NewRec -> NewProtRec in ");
                log_puts(m->name);
                log_puts(" at code offset ");
                log_int(i);
                log_ln();
                break;
            }
        }
    }
    if (nrCount > 0 || cpCount > 0) {
        log_puts("  [patch_newrec] ");
        log_puts(m->name);
        log_puts(": NewRec calls=");
        log_int(nrCount);
        log_puts(", CreateProcess calls=");
        log_int(cpCount);
        log_puts(", codeBase=");
        log_hex(m->codeBase);
        log_puts(", codeSize=");
        log_int(codeSize);
        log_ln();
    }
}

/* Detect protected types (those with EXCLUSIVE methods needing NewProtRec).
 * Scans method code for CALL Lock / CALL Unlock patterns.
 * Must be called after all modules are loaded and SysFix addresses resolved. */

static void detect_protected_types(void) {
    if (arch != &arch_i386) return;
    int32_t lockAddr = SysFix[LockSF].adr;
    if (lockAddr == 0) return;

    for (Module *m = objectList; m; m = m->link) {
        for (int32_t i = 0; i < m->nofTds; i++) {
            TypeDesc *t = m->tdescs[i];
            if (!t || t->isProtected) continue;
            if (strcmp(m->name, "AosModules") == 0 && strcmp(t->name, "Module") == 0) {
                /* Module SELF uses a monitor even without EXCLUSIVE methods. */
                t->isProtected = true;
                continue;
            }

            /* Check each of this type's new methods for CALL Lock */
            for (int32_t j = 0; j < t->nofNewMethods; j++) {
                int32_t entryNo = t->newMethods[j].entryNo;
                if (entryNo < 0 || entryNo >= m->nofEntries) continue;
                int32_t methodAddr = (int32_t)m->entries[entryNo];
                int32_t codeOfs = methodAddr - m->codeBase;
                if (codeOfs < 0 || codeOfs >= m->codeSize) continue;

                /* Scan forward for CALL Lock within reasonable range */
                int32_t limit = codeOfs + 4000;
                if (limit > m->codeSize - 5) limit = m->codeSize - 5;
                for (int32_t k = codeOfs; k <= limit; k++) {
                    if (m->code[k] != 0xE8) continue;
                    int32_t rel = get_dword(m->code, k + 1);
                    int32_t target = m->codeBase + k + 5 + rel;
                    if (target == lockAddr) {
                        t->isProtected = true;
                        log_puts("  Detected protected type: ");
                        log_puts(m->name); log_puts(".");
                        log_puts(t->name); log_ln();
                        goto next_type;
                    }
                }
            }
            next_type:;
        }
    }

    /* Propagate through inheritance: if base type is protected, derived is too */
    bool changed = true;
    while (changed) {
        changed = false;
        for (Module *m = objectList; m; m = m->link) {
            for (int32_t i = 0; i < m->nofTds; i++) {
                TypeDesc *t = m->tdescs[i];
                if (t && !t->isProtected && t->baseType && t->baseType->isProtected) {
                    t->isProtected = true;
                    log_puts("  Inherited protected: ");
                    log_puts(m->name); log_puts(".");
                    log_puts(t->name); log_ln();
                    changed = true;
                }
            }
        }
    }
}

/* Ref table parsing (FindAdr) */

static void get_num_from_refs(const uint8_t *refs, int32_t *i, int32_t *num) {
    int32_t n = 0;
    int32_t s = 0;
    uint8_t x = refs[(*i)++];
    while (x >= 128) {
        n += ((int32_t)x - 128) << s;
        s += 7;
        x = refs[(*i)++];
    }
    int32_t last = (int32_t)(x & 0x3F);
    if (x & 0x40) last -= 0x40;
    *num = n + (last << s);
}

static int32_t find_adr(Module *mod, const char *pat, int32_t type) {
    int32_t i = 0;
    int32_t m = mod->refSize;
    uint8_t ch = mod->refs[i++];

    while ((i < m) && ((ch == 0xF8) || (ch == 0xF9))) {
        int32_t ofs = 0;
        get_num_from_refs(mod->refs, &i, &ofs);
        if (ch == 0xF9) {
            int32_t t = 0;
            get_num_from_refs(mod->refs, &i, &t);
            i += 3; /* RetType, procLev, slFlag */
        }

        bool found = true;
        int32_t j = 0;
        do {
            ch = mod->refs[i++];
            found = found && (ch == (uint8_t)pat[j]);
            j++;
        } while (ch != 0);

        if (found && (type == Proc))
            return ofs;

        if (i < m) {
            ch = mod->refs[i++];
            while ((i < m) && (ch >= 0x01) && (ch <= 0x03)) {
                ch = mod->refs[i++];
                if ((ch >= 0x81) || (ch == 0x16) || (ch == 0x1D)) {
                    int32_t t = 0;
                    get_num_from_refs(mod->refs, &i, &t);
                }
                int32_t vofs = 0;
                get_num_from_refs(mod->refs, &i, &vofs);
                found = true;
                j = 0;
                do {
                    ch = mod->refs[i++];
                    found = found && (ch == (uint8_t)pat[j]);
                    j++;
                } while (ch != 0);
                if (found && (type == Var))
                    return vofs;
                if (i < m)
                    ch = mod->refs[i++];
            }
        }
    }

    fprintf(stderr, "ERROR: system fixup '%s.%s' not resolved\n", mod->name, pat);
    halt_msg("FindAdr: name not found");
    return 0;
}

/* Export table utilities */

static void assign_export_sizes(ExportDesc *exp, Module *m) {
    exp->done = true;
    int32_t size = exp->nofExp;
    if ((size == 0) || exp->dsc[0].done) return;
    exp->dsc[0].Adr = m->expAdr + m->expSize + 4;
    assert(((uint32_t)exp->dsc[0].Adr % 32) == 0);
    m->expSize += 32 * ((size * 16 + TagSize + ArrayDescSize + 31) / 32);
    for (int32_t i = 0; i < size; i++) assign_export_sizes(&exp->dsc[i], m);
}

static void set_tdesc_adr(Module *M, int32_t entry, TypeDesc *t) {
    int32_t i = 0;
    while (i < M->exportTree.nofExp) {
        ExportDesc *d = &M->exportTree.dsc[i];
        if (d->dsc && (d->dsc[0].adr == entry)) {
            d->dsc[0].type = t;
            return;
        }
        i++;
    }
}

static void find_tdesc_adr(Module *M, int32_t fp, TypeDesc **t) {
    int32_t i = 0;
    while (i < M->exportTree.nofExp && M->exportTree.dsc[i].fp != fp) i++;
    if (i < M->exportTree.nofExp) {
        *t = M->exportTree.dsc[i].dsc[0].type;
        return;
    }
    halt_msg("FindTDescAdr failed");
}

static void init_type(Module *m, int32_t idx) {
    if (!m->tdescs || idx >= m->nofTds)
        halt_msg("InitType out of bounds");
    TypeDesc *td = m->tdescs[idx];
    if (!td->initialized) {
        set_tdesc_adr(m, td->tdEntry, td);
        td->extlev = 0;
        int32_t baseModNo = td->baseMod;
        if (baseModNo != -1) {
            if (baseModNo == 0) {
                int32_t j = 0;
                while (j < m->nofTds && m->tdescs[j]->tdEntry != td->baseEntry) j++;
                init_type(m, j);
                td->baseType = m->tdescs[j];
            } else if (baseModNo > 0) {
                Module *baseMod = m->imports[baseModNo - 1];
                find_tdesc_adr(baseMod, td->baseEntry, &td->baseType);
            } else {
                halt_msg("InitType: invalid baseModNo");
            }
            assert(td->baseType);
            td->extlev = td->baseType->extlev + 1;
        }
        td->initialized = true;
    }
}

static void init_types(Module *m) {
    for (int32_t i = 0; i < m->nofTds; i++) init_type(m, i);
}

/* Object file block readers */

static void expect_tag(FILE *f, uint8_t tag, const char *modName) {
    uint8_t ch = read_u8(f);
    if (ch != tag) {
        (void)modName;
        err_msg(corruptedObjFile, modName);
    }
}

typedef struct {
    ExportDesc *ptr;
} ExportPtrWrap;

/* Context for recursive export loader (replaces nested function) */
typedef struct {
    FILE *f;
    Module *m;
    ExportDesc **structs;
    int *nofStr;
} LoaderCtx;

static void load_scope(LoaderCtx *c, ExportDesc *scope, int level, int32_t adr) {
    uint16_t nof = read_u16_le(c->f);
    scope->nofExp = (int16_t)nof;
    if (scope->nofExp != 0) {
        scope->dsc = (ExportDesc *)calloc((size_t)scope->nofExp, sizeof(ExportDesc));
        if (!scope->dsc)
            halt_msg("out of memory (export)");
        scope->dsc[0].adr = adr;
    } else {
        scope->dsc = NULL;
    }

    if (level == EUrecScope) {
        (*c->nofStr)++;
        if (*c->nofStr >= 1024)
            halt_msg("too many export structs");
        c->structs[*c->nofStr] = scope;
    }

    int32_t fp = read_num(c->f);
    int no = 0;
    int no2 = 0;

    while (fp != EUEnd) {
        if (fp == EURecord) {
            int32_t off = read_num(c->f);
            if (off < 0) {
                ExportDesc *old = c->structs[-off];
                scope->dsc[no2].nofExp = old->nofExp;
                scope->dsc[no2].dsc = old->dsc;
            } else {
                load_scope(c, &scope->dsc[no2], EUrecScope, off);
            }
        } else {
            if (level == EUobjScope) {
                scope->dsc[no].adr = read_num(c->f);
            }
            scope->dsc[no].fp = fp;
            no2 = no;
            no++;
        }
        fp = read_num(c->f);
    }
}

static void read_export(FILE *f, Module *m) {
    ExportDesc *structs[1024];
    memset(structs, 0, sizeof(structs));
    int nofStr = 0;

    expect_tag(f, 0x88, m->name);

    LoaderCtx ctx = {f, m, structs, &nofStr};
    memset(&m->exportTree, 0, sizeof(m->exportTree));
    load_scope(&ctx, &m->exportTree, EUobjScope, 0);
}

static void read_header(FILE *f, Module *m, int16_t *nofDataLinks, int16_t *nofLinks) {
    m->refSize = read_i32_le(f);
    m->nofEntries = (int32_t)read_i16_le(f);
    m->nofCmds = (int32_t)read_i16_le(f);
    m->nofPtrs = (int32_t)read_i16_le(f);
    m->nofTds = (int32_t)read_i16_le(f);
    m->nofImps = (int32_t)read_i16_le(f);
    *nofDataLinks = read_i16_le(f);
    *nofLinks = read_i16_le(f);
    m->dataSize = read_i32_le(f);
    m->conSize = (int32_t)read_i16_le(f);
    m->codeSize = (int32_t)read_u16_le(f);
    if (arch == &arch_arm32) m->codeSize *= 4;  /* ARM32: stored as word count */
    read_string(f, m->name, sizeof(m->name));

    if (Trace) {
        log_puts("refsize = "); log_hex(m->refSize); log_ln();
        log_puts("nofEntries = "); log_hex(m->nofEntries); log_ln();
        log_puts("nofCmds  = "); log_hex(m->nofCmds); log_ln();
        log_puts("nofPtrs  = "); log_hex(m->nofPtrs); log_ln();
        log_puts("nofTds  = "); log_hex(m->nofTds); log_ln();
        log_puts("nofImps  = "); log_hex(m->nofImps); log_ln();
        log_puts("nofDataLinks  = "); log_hex(*nofDataLinks); log_ln();
        log_puts("nofLinks  = "); log_hex(*nofLinks); log_ln();
        log_puts("dataSize  = "); log_hex(m->dataSize); log_ln();
        log_puts("conSize  = "); log_hex(m->conSize); log_ln();
        log_puts("codeSize  = "); log_hex(m->codeSize); log_ln();
        log_puts("name  = "); log_puts(m->name); log_ln();
    }
}

static void read_entry(FILE *f, Module *m) {
    if (m->nofEntries > 0) {
        m->entries = (uint32_t *)calloc((size_t)m->nofEntries, sizeof(uint32_t));
        if (!m->entries)
            halt_msg("out of memory (entries)");
    }
    expect_tag(f, 0x82, m->name);
    for (int32_t i = 0; i < m->nofEntries; i++) {
        m->entries[i] = (uint32_t)read_u16_le(f);
        if (arch == &arch_arm32) m->entries[i] *= 4;  /* ARM32: stored as word count */
    }
}

static void read_cmd(FILE *f, Module *m) {
    if (m->nofCmds > 0) {
        m->cmds = (CommandDesc *)calloc((size_t)m->nofCmds, sizeof(CommandDesc));
        if (!m->cmds)
            halt_msg("out of memory (cmds)");
    }
    expect_tag(f, 0x83, m->name);
    for (int32_t i = 0; i < m->nofCmds; i++) {
        read_string(f, m->cmds[i].name, sizeof(m->cmds[i].name));
        /* AOS: strip leading '$' and mark as parameterized command */
        if (m->cmds[i].name[0] == '$') {
            m->cmds[i].has_param = true;
            memmove(m->cmds[i].name, m->cmds[i].name + 1, strlen(m->cmds[i].name));
        } else {
            m->cmds[i].has_param = false;
        }
        m->cmds[i].adr = (int32_t)read_u16_le(f);
        if (arch == &arch_arm32) m->cmds[i].adr *= 4;  /* ARM32: stored as word count */
    }
}

static void read_ptr(FILE *f, Module *m) {
    if (m->nofPtrs > 0) {
        m->ptrTab = (int32_t *)calloc((size_t)m->nofPtrs, sizeof(int32_t));
        if (!m->ptrTab)
            halt_msg("out of memory (ptrTab)");
    }
    expect_tag(f, 0x84, m->name);
    for (int32_t i = 0; i < m->nofPtrs; i++) {
        m->ptrTab[i] = read_i32_le(f);
        m->ptrTab[i] -= (m->ptrTab[i] % 4);
    }
}

static void read_import(FILE *f, Module *m) {
    if (m->nofImps > 0) {
        m->imports = (Module **)calloc((size_t)m->nofImps, sizeof(Module *));
        if (!m->imports)
            halt_msg("out of memory (imports)");
    }
    expect_tag(f, 0x85, m->name);
    for (int32_t mno = 0; mno < m->nofImps && res == done; mno++) {
        ModuleName mname;
        read_string(f, mname, sizeof(mname));
        Module *imp = find_module(mname);
        if (!imp)
            halt_msg("Imported module not loaded");
        imp->refcnt++;
        m->imports[mno] = imp;
    }
}

static DataLinkEntry *read_data_links(FILE *f, Module *m, int16_t nofDataLinks) {
    (void)m;
    expect_tag(f, 0x8D, m->name);
    if (nofDataLinks <= 0) return NULL;
    DataLinkEntry *dataLinks = (DataLinkEntry *)calloc((size_t)nofDataLinks, sizeof(DataLinkEntry));
    if (!dataLinks)
        halt_msg("out of memory (dataLinks)");

    for (int16_t i = 0; i < nofDataLinks; i++) {
        dataLinks[i].mod = read_u8(f);
        dataLinks[i].entry = read_i16_le(f);
        dataLinks[i].nofFixups = read_i16_le(f);
        if (dataLinks[i].nofFixups > 0) {
            dataLinks[i].offset = (uint32_t *)calloc((size_t)dataLinks[i].nofFixups, sizeof(uint32_t));
            if (!dataLinks[i].offset)
                halt_msg("out of memory (dataLinks offsets)");
            for (int16_t j = 0; j < dataLinks[i].nofFixups; j++) {
                dataLinks[i].offset[j] = read_u16_le(f);
                if (arch == &arch_arm32) dataLinks[i].offset[j] *= 4;  /* ARM32: stored as word count */
            }
        }
    }

    return dataLinks;
}

static LinkEntry *read_links(FILE *f, Module *m, int16_t nofLinks) {
    expect_tag(f, 0x86, m->name);
    if (nofLinks <= 0) return NULL;
    LinkEntry *links = (LinkEntry *)calloc((size_t)nofLinks, sizeof(LinkEntry));
    if (!links)
        halt_msg("out of memory (links)");
    for (int16_t i = 0; i < nofLinks; i++) {
        links[i].mod = read_u8(f);
        links[i].entry = read_u8(f);
        links[i].link = read_u16_le(f);
        /* ARM32: link offsets stored as word count (÷4), except case table (entry 255)
           which stores constant-pool byte offsets */
        if (arch == &arch_arm32 && links[i].entry != 255)
            links[i].link *= 4;
    }
    return links;
}

static void read_data_const(FILE *f, Module *m) {
    m->dataSize = align_up(m->dataSize, 8);
    int32_t total = m->dataSize + m->conSize;
    if (total > 0) {
        m->data = (uint8_t *)calloc((size_t)total, 1);
        if (!m->data)
            halt_msg("out of memory (data)");
    }
    expect_tag(f, 0x87, m->name);
    int32_t t = m->dataSize;
    for (int32_t i = 0; i < m->conSize; i++) {
        m->data[t++] = read_u8(f);
    }
}

static void read_code(FILE *f, Module *m) {
    if (m->codeSize > 0) {
        m->code = (uint8_t *)calloc((size_t)m->codeSize, 1);
        if (!m->code)
            halt_msg("out of memory (code)");
    }
    expect_tag(f, 0x89, m->name);
    read_bytes(f, m->code, (size_t)m->codeSize);
}

static void read_type(FILE *f, Module *m) {
    expect_tag(f, 0x8B, m->name);
    if (res != done) return;
    if (m->nofTds > 0) {
        m->tdescs = (TypeDesc **)calloc((size_t)m->nofTds, sizeof(TypeDesc *));
        if (!m->tdescs)
            halt_msg("out of memory (tdescs)");
    }

    for (int32_t i = 0; i < m->nofTds; i++) {
        TypeDesc *td = (TypeDesc *)calloc(1, sizeof(TypeDesc));
        if (!td)
            halt_msg("out of memory (TypeDesc)");
        td->initialized = false;
        td->module = m;

        td->size = read_i32_le(f);
        td->tdEntry = read_i16_le(f);
        td->baseMod = read_i16_le(f);
        td->baseEntry = read_i32_le(f);
        td->nofMethods = read_i16_le(f);
        (void)read_i16_le(f); /* nofInhMeth */
        td->nofNewMethods = read_i16_le(f);
        td->nofPtrs = read_i16_le(f);
        read_string(f, td->name, sizeof(td->name));

        if (td->nofNewMethods > 0) {
            td->newMethods = (NewMethod *)calloc((size_t)td->nofNewMethods, sizeof(NewMethod));
            if (!td->newMethods)
                halt_msg("out of memory (newMethods)");
            for (int32_t j = 0; j < td->nofNewMethods; j++) {
                td->newMethods[j].mthNo = read_i16_le(f);
                td->newMethods[j].entryNo = read_i16_le(f);
            }
        }
        if (td->nofPtrs > 0) {
            td->ptrOffset = (int32_t *)calloc((size_t)td->nofPtrs, sizeof(int32_t));
            if (!td->ptrOffset)
                halt_msg("out of memory (ptrOffset)");
            for (int32_t j = 0; j < td->nofPtrs; j++) td->ptrOffset[j] = read_i32_le(f);
        }

        /* td size calculations, exact values matching dump_types layout.
         * Uses the same address-based j-padding and ArrayBit alignment. */
        assert(((uint32_t)(m->typeTableAdr + m->typeTableSize + 4) % Boundary) == 0);
        { int32_t blockStart = m->typeTableAdr + m->typeTableSize;
          /* j padding: same formula as dump_types (*next before j = blockStart + 120 + nofMethods*4) */
          int32_t nextBeforeJ = blockStart + 120 + td->nofMethods * 4;
          int32_t j = (-nextBeforeJ - 12) % 16;
          if (j < 0) j += 16;
          /* Position after j-padding + methods + ext-table + tags (all pre-accounted) */
          int32_t posAfterTags = nextBeforeJ + j;
          /* Conditional alignment padding: (tdAdr+4) must have ArrayBit (bit 2) = 0 */
          int needPad = ((uint32_t)(posAfterTags + 4) & 4) ? 1 : 0;
          td->tdAdr = posAfterTags + needPad * 4;
          assert(((uint32_t)(td->tdAdr + 4) & 4) == 0);
          /* tdSize = block data bytes = from (blockStart+4) to end of sentinel */
          /* Reserve room for monitor pointers before protection is inferred. */
          int32_t dataEnd = td->tdAdr + 4 + 4 + (td->nofPtrs + AosProtPtrCount) * 4 + 4;
          td->tdSize = dataEnd - (blockStart + 4);
        }

        /* write td address in constants section.
         * The type tag must point to the recsize word (tdAdr+4), not the
         * self-tag word (tdAdr), because NewRec/NewProtRec do
         * SYSTEM.GET(tag, size) and Mark expects tag = ADR(recsize). */
        put_dword(m->data + m->dataSize, td->tdEntry, td->tdAdr + 4);

        td->padSize = (-td->tdSize - 4) % Boundary;
        if (td->padSize < 0) td->padSize += Boundary;
        m->typeTableSize += 4 + td->tdSize + td->padSize;

        assert((m->typeTableSize % 32) == 0);

        m->tdescs[i] = td;

        /* Debug: print type descriptor info */
        log_puts("  TD["); log_int(i); log_puts("] ");
        log_puts(m->name); log_puts("."); log_puts(td->name);
        log_puts(" tdAdr="); log_hex(td->tdAdr);
        log_puts(" size="); log_int(td->size);
        log_puts(" nofMethods="); log_int(td->nofMethods);
        log_puts(" tdEntry="); log_int(td->tdEntry);
        log_puts(" baseMod="); log_int(td->baseMod);
        log_puts(" baseEntry="); log_int(td->baseEntry);
        log_ln();
    }
}

static void read_ref(FILE *f, Module *m) {
    if (m->refSize > 0) {
        m->refs = (uint8_t *)calloc((size_t)m->refSize, 1);
        if (!m->refs)
            halt_msg("out of memory (refs)");
    }
    expect_tag(f, 0x8C, m->name);
    read_bytes(f, m->refs, (size_t)m->refSize-1);
}

/* Use block checking (linking imported refs) */

static void check_use_block(FILE *f, Module *M, DataLinkEntry *dataLinks);

static void fixup_var_for_use(Module *M, DataLinkEntry *dataLinks, int32_t link, int32_t fixval) {
    fixup_var(M->code, dataLinks, link, fixval, M->codeBase);
}

static void fixup_call_for_use(Module *M, int32_t link, int32_t fixval) {
    fixup_call(M->code, M->codeBase, link, fixval);
}

static void check_scope(FILE *f, ExportDesc *scope, int level, Module *M, Module *mod, DataLinkEntry *dataLinks) {
    bool tmpErr = (level == EUerrScope);
    int32_t fp = read_num(f);
    int32_t i = 0;

    while (fp != EUEnd) {
        if (fp == EURecord) {
            int32_t link = read_num(f);
            if (tmpErr) {
                check_scope(f, &scope->dsc[i], EUerrScope, M, mod, dataLinks);
            } else {
                if (scope->dsc[i].dsc) {
                    if (link != 0) {
                        ExportDesc *tadr = &scope->dsc[i].dsc[0];
                        int32_t tdadr = get_dword(mod->data + mod->dataSize, tadr->adr);
                        put_dword(M->data + M->dataSize, -link, tdadr);
                    }
                }
                check_scope(f, &scope->dsc[i], EUrecScope, M, mod, dataLinks);
            }
        } else {
            char name[256];
            read_string(f, name, sizeof(name));
            if (level >= EUobjScope) tmpErr = false;
            int32_t link = 0;
            if (level == EUobjScope) link = read_num(f);

            i = 0;
            while (i < scope->nofExp && scope->dsc[i].fp != fp) i++;
            if (i >= scope->nofExp) {
                err_msg(incompImport, mod->name);
                tmpErr = true;
                if (logFile) {
                    log_ln();
                    log_ch('\t');
                    if (strcmp(name, "@") == 0) log_puts("RECORD ");
                    else log_puts(name);
                    log_puts(" incompatible");
                    log_ln();
                }
                i = scope->nofExp - 1;
            } else if ((level == EUobjScope) && (link != 0)) {
                if ((and32(link, (int32_t)EUProcFlag) == 0)) {
                    fixup_var_for_use(M, dataLinks, link, mod->sb + scope->dsc[i].adr);
                } else {
                    int32_t codeLink = link - (int32_t)EUProcFlag;
                    int32_t procAdr = scope->dsc[i].adr;
                    if (arch == &arch_arm32) { codeLink *= 4; procAdr *= 4; }  /* ARM32: stored as word count */
                    fixup_call_for_use(M, codeLink, procAdr + mod->codeBase);
                }
            }
        }

        fp = read_num(f);
    }
}

/* Forward decl: Load */
static void load_module(Module **m, const char *name, int32_t *base);

static void check_use_block(FILE *f, Module *M, DataLinkEntry *dataLinks) {
    ModuleName name;
    read_string(f, name, sizeof(name));
    while (name[0] != 0 && res == done) {
        Module *mod = find_module(name);
        if (!mod) {
            int32_t tmpBase = imageSize;
            load_module(&mod, name, &tmpBase);
            imageSize = tmpBase;
        }
        if (res == done) {
            check_scope(f, &mod->exportTree, EUobjScope, M, mod, dataLinks);
        }
        read_string(f, name, sizeof(name));
    }
}

static void read_use(FILE *f, Module *m, DataLinkEntry *dataLinks) {
    expect_tag(f, 0x8A, m->name);
    check_use_block(f, m, dataLinks);
}

/* Dumping / image writing */

static void write_zeros(FILE *out, int32_t n);

static void dump_ptr_header(FILE *out, int32_t address, int32_t size, int32_t *adrPad, int32_t *sizePad) {
    int32_t header[7];
    *adrPad = align_up(address + 4, Boundary) - 4 - address;
    *sizePad = align_up(size + 28, Boundary) - size;
    header[0] = (address + *adrPad) + 4;
    header[1] = (size + *sizePad) - 4;
    header[2] = -4;
    header[3] = 0;
    header[4] = 0;
    header[5] = 0;
    header[6] = header[0];

    if (*adrPad > 0) write_bytes(out, padding, (size_t)*adrPad);
    for (int i = 0; i < 7; i++) write_i32_le(out, header[i]);
    *sizePad -= 28;
}

/* VarByName - Find a global variable offset in the reference block.
 * Translated from AosLinker0.Mod VarByName procedure.
 * Returns the variable offset (relative to sb), or 0 if not found. */
static int32_t aos_var_by_name(const uint8_t *refs, int32_t refSize, const char *name) {
    int32_t i = 0, m = refSize;
    if (i >= m) return 0;

    /* Skip the refs header: expect 0xF8, 0x00, "$$", 0x00 */
    if (refs[i] == 0xF8) {
        i++;
        if (i < m && refs[i] == 0x00) i++;
        /* skip "$$\0" */
        while (i < m && refs[i] != 0) i++;
        if (i < m) i++; /* skip terminating 0 */
    }
    if (i >= m) return 0;

    uint8_t mode = refs[i]; i++;
    while (i < m && (mode == 0x01 || mode == 0x03)) { /* var modes */
        uint8_t type = refs[i]; i++;
        if (type >= 0x81 || type == 0x16 || type == 0x1D) {
            /* skip dim/tdadr (compressed number) */
            int32_t dummy = 0;
            get_num_from_refs(refs, &i, &dummy);
        }
        int32_t adr = 0;
        get_num_from_refs(refs, &i, &adr);

        /* read name */
        char s[32];
        int32_t j = 0;
        while (i < m && j < 31) {
            s[j] = (char)refs[i]; i++; j++;
            if (s[j-1] == 0) break;
        }
        s[j] = 0;

        if (strcmp(s, name) == 0) {
            return adr;
        }
        if (i < m) { mode = refs[i]; i++; }
        else break;
    }
    return 0;
}

/* Find a module by name in the objectList */
static Module *find_module_by_name(const char *name) {
    Module *m = objectList;
    while (m) {
        if (strcmp(m->name, name) == 0) return m;
        m = m->link;
    }
    return NULL;
}

/* Find the address of a named command in a module's command table */
static int32_t find_command_adr(Module *m, const char *cmdName) {
    for (int32_t i = 0; i < m->nofCmds; i++) {
        if (strcmp(m->cmds[i].name, cmdName) == 0)
            return m->cmds[i].adr;
    }
    return 0;
}

static void dump_init_calls(FILE *out, int32_t *entry, int32_t stack_size, int32_t image_base, bool multiboot) {
    log_puts("Init block at "); log_hex(*entry); log_ln();

    /* Compute preamble size (inside the NewSys block user data) */
    int32_t preamble_size = 0;

    if (debugLoop) {
        preamble_size += arch->debug_loop_size;
    }

    if (stack_size > 0) {
        if (arch == &arch_i386) {
            preamble_size = multiboot ? 6 : 5;
        } else if (arch == &arch_arm32) {
            preamble_size = 32;
            if (hypToSvc) preamble_size += 44;
            if (coreParking) preamble_size += 20;
            if (multiboot) preamble_size += 4;
        } else {
            preamble_size = multiboot ? 16 : 8;
        }
    }

    /* Per-module debug markers (bring-up only) have been removed. */

    /* +1 call for AosActive.Terminate at the end */
    int32_t initCodeSize = (nofEntryPoints + 1) * arch->call_instr_size + arch->halt_seq_size + preamble_size;

    /* AOS: init code is wrapped in a NewSys block */
    int32_t blkSize = aos_newsys_block_size(initCodeSize);
    int32_t blkBase = *entry;
    int32_t sysTag = blkBase + 4;

    /* Write NewSys header.
     * IMPORTANT: MarkBit must NOT be set on these tags!  SysBlk pointers
     * (base+28) always have bits 3-4 set, so Mark enters the SubObj path.
     * The SubObj path reads the indirect tag at offset 24 and follows two
     * levels of indirection to reach the main tag at offset 0.  When MarkBit
     * is set at offset 24 the indirection computes a misaligned address,
     * causing the ASSERT at line 250 of AosHeap.Mark to fail.
     *
     * Without MarkBit, the SubObj path works correctly:
     *   1. AosHeap.initBlock (PTR, GC-traced) anchors the init block
     *   2. FindRoots reads initBlock, calls Mark(initBlock)
     *   3. Mark follows SubObj path, sets MarkBit at offset 0
     *   4. Sweep preserves the block
     *
     * AosHeap.Init also auto-detects the init block as the last static
     * block and sets initBlock := p+(4+24) for the SysBlk pointer. */
    write_i32_le(out, sysTag);      /* tag WITHOUT MarkBit */
    write_i32_le(out, blkSize - 4);
    write_i32_le(out, AosMinPtrOfs - 4);
    write_i32_le(out, 0);
    write_i32_le(out, 0);
    write_i32_le(out, 0);
    write_i32_le(out, sysTag);      /* SysBlk tag WITHOUT MarkBit */

    int32_t initCodeStart = blkBase + 28;
    log_puts("Init code at "); log_hex(initCodeStart); log_ln();
    int32_t pc = initCodeStart;

    if (debugLoop) {
        pc += arch->EmitDebugLoop(out);
    }

    if (stack_size > 0) {
        int32_t initial_sp = image_base + imageSize + blkSize;
        int32_t emitted = arch->EmitStackPreamble(out, initial_sp, multiboot);
        pc += emitted;
    }

    /* Call module bodies */
    InitPointNode *ip = initPointList;
    while (ip) {
        log_puts("Body at "); log_hex(ip->entryPoint); log_ln();
        arch->WriteCallInstruction(out, ip->entryPoint, pc);
        pc += arch->call_instr_size;
        ip = ip->next;
    }

    /* 6) AOS: Call AosActive.Terminate */
    {
        Module *activeM = find_module_by_name("AosActive");
        if (activeM) {
            int32_t termAdr = find_command_adr(activeM, "Terminate");
            if (termAdr != 0) {
                log_puts("Terminate at "); log_hex(termAdr); log_ln();
                arch->WriteCallInstruction(out, termAdr, pc);
                pc += arch->call_instr_size;
            } else {
                log_puts("WARNING: AosActive.Terminate command not found\n");
                arch->WriteCallInstruction(out, pc + arch->call_instr_size, pc);
                pc += arch->call_instr_size;
            }
        } else {
            log_puts("WARNING: AosActive module not found\n");
            arch->WriteCallInstruction(out, pc + arch->call_instr_size, pc);
            pc += arch->call_instr_size;
        }
    }

    /* 7) Halt sequence */
    arch->EmitHaltSequence(out);

    /* Pad to block size */
    int32_t written = pc - initCodeStart + arch->halt_seq_size;
    int32_t blkPad = blkSize - 28 - written;
    if (blkPad > 0) write_zeros(out, blkPad);

    /* 8) AOS: Patch initBlock pointers using VarByName.
     * root was already patched before dump_modules so it's in the image.
     * initBlock must be patched via seek since module data is already written.
     *
     * We patch TWO initBlock variables:
     *   AosModules.initBlock (SYSTEM.PTR), used by AosLoader to find init code
     *   AosHeap.initBlock    (PTR)       , GC-traced anchor that keeps the
     *                                       init block alive across all GC cycles
     *
     * AosModules.initBlock is SYSTEM.PTR (untraced), so the GC never follows it.
     * AosHeap.initBlock is PTR (traced): the GC's module FindRoots walks the
     * ptrAdr table and calls Mark(initBlock), which sets MarkBit on the block
     * tag at offset 0.  Sweep then sees the MarkBit and preserves the block.
     * Without this, the second GC frees the init block and DebugClear fills
     * it with 0xDEADDEAD, causing a triple-fault reboot loop. */
    {
        long savedPos = ftell(out);

        /* Patch AosModules.initBlock */
        Module *modsM = find_module_by_name("AosModules");
        if (modsM && modsM->refs && modsM->refSize > 0) {
            int32_t initOfs = aos_var_by_name(modsM->refs, modsM->refSize, "initBlock");
            if (initOfs != 0) {
                int32_t fileOfs = modsM->sb + initOfs - imageBase;
                seek_abs(out, fileOfs);
                write_i32_le(out, initCodeStart);
                log_puts("Patched AosModules.initBlock at sb+"); log_int(initOfs);
                log_puts(" (file offset "); log_hex(fileOfs); log_puts(")\n");
            } else {
                log_puts("WARNING: AosModules.initBlock not found in refs\n");
            }
        } else {
            log_puts("WARNING: AosModules module not found or has no refs\n");
        }

        /* Patch AosHeap.initBlock, the GC-traced anchor */
        Module *heapM = find_module_by_name("AosHeap");
        if (heapM && heapM->refs && heapM->refSize > 0) {
            int32_t initOfs = aos_var_by_name(heapM->refs, heapM->refSize, "initBlock");
            if (initOfs != 0) {
                int32_t fileOfs = heapM->sb + initOfs - imageBase;
                seek_abs(out, fileOfs);
                write_i32_le(out, initCodeStart);
                log_puts("Patched AosHeap.initBlock at sb+"); log_int(initOfs);
                log_puts(" (file offset "); log_hex(fileOfs); log_puts(")\n");
            } else {
                log_puts("WARNING: AosHeap.initBlock not found in refs\n");
            }
        } else {
            log_puts("WARNING: AosHeap module not found or has no refs\n");
        }

        fseek(out, savedPos, SEEK_SET);
    }

    *entry = blkBase + blkSize;
}

static void patch_header(FILE *out, int32_t base, int32_t entry, int32_t size) {
    arch->PatchImageHeader(out, base, entry, size, ramSize);
}

static void insert_pad(FILE *out, int32_t *pos, int32_t size, int32_t alignTo) {
    int32_t padSize = (-size) % alignTo;
    if (padSize < 0) padSize += alignTo;
    write_bytes(out, padding, (size_t)padSize);
    *pos += size + padSize;
}

static int32_t get_method_address(int32_t n, TypeDesc *t) {
    if (!t) {
        halt_msg("GetMethodAddress: NIL type");
    }
    for (int32_t i = 0; i < t->nofNewMethods; i++) {
        if (t->newMethods[i].mthNo == n) {
            return (int32_t)t->module->entries[t->newMethods[i].entryNo];
        }
    }
    return get_method_address(n, t->baseType);
}

static void dump_types(FILE *out, Module *m, int32_t *next) {
    for (int32_t i = 0; i < m->nofTds; i++) {
        /* Align block start to offset 28 mod 32 (Boundary) */
        { int32_t pad28 = ((28 - ((uint32_t)*next % Boundary)) + Boundary) % Boundary;
          if (pad28 > 0) { write_bytes(out, padding, (size_t)pad28); *next += pad28; }
        }
        assert(((uint32_t)*next % Boundary) == 28);
        TypeDesc *t = m->tdescs[i];
        int32_t blockStart = *next;
        int32_t tag = *next + 4;
        t->blockAdr = blockStart + 4;  /* RecBlk data start = TypeDesc pointer */

        /* Header: 14 words (56 bytes)
         * Layout matches AOS NewType (TypeDesc record):
         *   blockStart+0:  RecBlk tag (= blockStart+4)
         *   TypeDesc+0  (blockStart+4):  tdSize (patched below)
         *   TypeDesc+4  (blockStart+8):  sentinel = MinPtrOfs-4
         *   TypeDesc+8  (blockStart+12): tag (= TypeTag ptr, patched below)
         *   TypeDesc+12 (blockStart+16): flags (extlev in low bits)
         *   TypeDesc+16 (blockStart+20): module (= ModOfs)
         *   TypeDesc+20 (blockStart+24): name[32] (= TypeNameOfs)
         */
        write_i32_le(out, tag);
        write_i32_le(out, 0);           /* tdSize placeholder, patched below */
        write_i32_le(out, 0xBFFFFFFC);  /* sentinel = MinPtrOfs-4 (no traced ptrs in RecBlk) */
        write_i32_le(out, 0);           /* TypeTag placeholder, patched below */
        { uint32_t flags = (uint32_t)t->extlev;
          if (t->isProtected) flags |= (1u << 31);  /* ProtTypeBit */
          write_i32_le(out, (int32_t)flags); }   /* flags (extlev in low bits, ProtTypeBit in high bit) */
        write_i32_le(out, m->modDescAdr); /* module pointer (at ModOfs=16) */
        write_bytes(out, t->name, 32);  /* name[32] (at TypeNameOfs=20) */
        *next += 56;

        /* Pre-account for methods + extension table */
        *next += t->nofMethods * 4 + 16 * 4;

        /* j padding: align *next to 4 mod 16 */
        int32_t j = (-(*next) - 12) % 16;
        if (j < 0) j += 16;
        *next += j;
        assert(((uint32_t)*next % 16) == 4);
        for (int32_t k = 0; k < j / 4; k++) write_i32_le(out, 0);

        /* methods (reverse order) */
        for (int32_t k = t->nofMethods - 1; k >= 0; k--)
            write_i32_le(out, get_method_address(k, t));

        /* extension table padding */
        for (int32_t k = t->extlev + 1; k <= 15; k++) write_i32_le(out, 0);

        /* extension table tag entries */
        TypeDesc *cur = t;
        while (cur) {
            write_i32_le(out, cur->tdAdr + 4);
            if (cur->extlev != 0) cur = cur->baseType;
            else break;
        }

        /* Conditional alignment padding: ensures (tdAdr+4) has ArrayBit = 0 */
        if (((uint32_t)(*next + 4)) & 4) {
            write_i32_le(out, 0);
            *next += 4;
        }
        assert(((uint32_t)(*next + 4) & 4) == 0);

        /* Compute exact tdAdr and patch constant section if needed */
        { int32_t expected = t->tdAdr;
          if (*next != expected) {
            fprintf(stderr, "WARN: tdAdr mismatch for %s.%s: read_type=0x%08X dump_types=0x%08X diff=%d\n",
                    m->name, t->name, (unsigned)expected, (unsigned)*next, *next - expected);
          }
        }
        t->tdAdr = *next;
        { long savedPos = ftell(out);
          /* Patch constant section type tag */
          int32_t fileOfs = (m->sb + t->tdEntry) - imageBase;
          seek_abs(out, fileOfs);
          write_i32_le(out, t->tdAdr + 4);
          /* Patch header: tdSize at blockStart+4, tdAdr at blockStart+12 */
          fseek(out, savedPos, SEEK_SET);
        }

        /* Self-tag (indirect tag at tdAdr, = ptr+rootOfs-4 in NewType):
         * Must store blockAdr (= TypeDesc pointer = ptr in NewType).
         * The SubObj path does: GET(block-4, tag); t = (tag-{ArrayBit})-4;
         * GET(t, tag); tag = (tag-{MarkBit})-4; ASSERT(t=tag);
         * With self-tag=blockAdr: t = blockAdr-4 = blockStart;
         *   RecBlk tag at blockStart = blockAdr; (blockAdr-{MarkBit})-4 = blockStart. ✓
         * This also prevents HALT(99): the RecBlk tag value has no SubObjBit. */
        write_i32_le(out, t->blockAdr);
        *next += 4;

        /* Record size + pointer offsets + sentinel */
        write_i32_le(out, t->size);
        for (int32_t k = 0; k < t->nofPtrs; k++) write_i32_le(out, t->ptrOffset[k]);
        if (t->isProtected) {
            /* AosHeap.NewType: awaitingLock, awaitingCond, lockedBy. */
            for (int32_t k = 0; k < AosProtPtrCount; k++) write_i32_le(out, -36 + k * 4);
        }
        int32_t nofPtrs = t->nofPtrs + (t->isProtected ? AosProtPtrCount : 0);
        write_i32_le(out, AosMinPtrOfs - 4 * (nofPtrs + 1));
        if (!t->isProtected) write_zeros(out, AosProtPtrCount * 4);
        *next += 4 + (t->nofPtrs + AosProtPtrCount) * 4 + 4;

        /* Compute actual tdSize (block data size) and end-of-block padding */
        int32_t actualTdSize = *next - (blockStart + 4);
        int32_t endPad = (-(actualTdSize + 4)) % Boundary;
        if (endPad < 0) endPad += Boundary;
        if (endPad > 0) { write_bytes(out, padding, (size_t)endPad); *next += endPad; }

        /* Patch tdSize in the header (blockStart + 4) */
        { long savedPos = ftell(out);
          int32_t tdSizeFileOfs = (blockStart + 4) - imageBase;
          seek_abs(out, tdSizeFileOfs);
          write_i32_le(out, actualTdSize);
          /* Also patch TypeDesc.tag in header (blockStart + 12 = TypeDesc+8) */
          seek_abs(out, tdSizeFileOfs + 8);
          write_i32_le(out, t->tdAdr + 4);  /* TypeTag = ADR(recSize) */
          fseek(out, savedPos, SEEK_SET);
        }
    }
}

static void dump_export(FILE *out, ExportDesc *exp, int32_t *next, int32_t tag) {
    assert(((uint32_t)*next % 32) == 0);
    int32_t num = exp->nofExp;
    exp->done = false;
    if ((num == 0) || !exp->dsc[0].done) return;

    /* The tag is written into the 4 bytes just before *next (pre-allocated in padding) */
    assert(exp->dsc[0].Adr == *next);
    write_i32_le(out, tag);

    /* Runtime pointer P = Adr + TagSize (tag sits at Adr, so P-4 = tag).
     * Layout from P (mirrors AosHeap.NewArr ArrayBlk):
     *   P[0]  = lastElemToMark (a), P[4] = reserved/NIL (b),
     *   P[8]  = firstElem (c),      P[12] = len,
     *   elements start at Adr + TagSize + ArrayDescSize (= P + 16). */
    int32_t firstElem = exp->dsc[0].Adr + TagSize + ArrayDescSize;
    ArrayDesc arrHdr;
    arrHdr.a = firstElem + (num - 1) * 16;   /* lastElemToMark */
    arrHdr.b = 0;                            /* reserved for Mark */
    arrHdr.c = firstElem;                    /* firstElem */
    arrHdr.len = num;

    write_i32_le(out, arrHdr.a);
    write_i32_le(out, arrHdr.b);
    write_i32_le(out, arrHdr.c);
    write_i32_le(out, arrHdr.len);

    for (int32_t i = 0; i < num; i++) {
        write_i32_le(out, exp->dsc[i].fp);
        write_i32_le(out, exp->dsc[i].adr);
        write_u16_le(out, (uint16_t)exp->dsc[i].nofExp);
        write_u16_le(out, 0);
        if (exp->dsc[i].nofExp == 0) write_i32_le(out, 0);
        else write_i32_le(out, exp->dsc[i].dsc[0].Adr + TagSize);  /* runtime ptr = Adr+tag */
    }

    insert_pad(out, next, TagSize + ArrayDescSize + num * 16, 32);
    for (int32_t i = 0; i < num; i++) dump_export(out, &exp->dsc[i], next, tag);
}

/* Write one AOS sub-array inside a NewSys block.
 * tag = indirect tag value (points to NewSys tag).
 * elements / elemSize = array dimensions.
 * Returns the padded size consumed (== aos_arr_size). */
static int32_t write_aos_arr(FILE *out, int32_t tag, int32_t elements, int32_t elemSize) {
    int32_t totalSize = aos_arr_size(elements, elemSize);
    int32_t dataBytes = elements * elemSize;
    int32_t padBytes = totalSize - AosArrHdrSize - 4 - dataBytes;
    write_i32_le(out, tag);          /* indirect tag of *next* sub-obj */
    write_i32_le(out, 0);            /* array hdr field a */
    write_i32_le(out, 0);            /* array hdr field b */
    write_i32_le(out, 0);            /* array hdr field c */
    write_i32_le(out, elements);     /* dimension 0 */
    /* element data will be written by caller; emit placeholder zeros */
    (void)dataBytes; (void)padBytes;
    return totalSize;
}

/* Emit `n` zero bytes */
static void write_zeros(FILE *out, int32_t n) {
    while (n > 0) {
        int32_t chunk = n > PaddingSize ? PaddingSize : n;
        write_bytes(out, padding, (size_t)chunk);
        n -= chunk;
    }
}

static void dump_modules(FILE *out) {
    Module *m = objectList;
    int32_t prevmod = 0;

    /* Find the AosModules.Module type descriptor so we can write the correct
     * type tag at offset ProtOfs (48) of each module descriptor PROT block.
     * NewProtRec stores: SYSTEM.PUT(ptr+(ProtOfs-4), tag) where tag = tdAdr+4.
     * Mark reads: SYSTEM.GET(block-4, tag) to get the type tag for traversal. */
    int32_t moduleTypeTag = 0;
    {
        Module *modsM = find_module_by_name("AosModules");
        if (modsM) {
            for (int32_t i = 0; i < modsM->nofTds; i++) {
                if (strcmp(modsM->tdescs[i]->name, "Module") == 0) {
                    moduleTypeTag = modsM->tdescs[i]->tdAdr + 4;
                    log_puts("Module type tag (ADR(recsize)) = ");
                    log_hex(moduleTypeTag); log_ln();
                    break;
                }
            }
        }
        if (moduleTypeTag == 0)
            log_puts("WARNING: AosModules.Module type descriptor not found\n");
    }

    /* Find AosModules.ExportDesc type descriptor.  Its ADR(recSize) (= tdAdr+4)
     * is the element tag for the export descriptor arrays we emit; with the
     * ArrayBit set it lets the GC Mark walk the export arrays exactly like the
     * ones AosLoader builds via NewArr.  Without a real element tag the GC
     * cannot traverse export.dsc (it would read a bogus type descriptor). */
    int32_t exportDescTag = 0;
    {
        Module *modsM = find_module_by_name("AosModules");
        if (modsM) {
            for (int32_t i = 0; i < modsM->nofTds; i++) {
                if (strcmp(modsM->tdescs[i]->name, "ExportDesc") == 0) {
                    exportDescTag = (modsM->tdescs[i]->tdAdr + 4) | AosArrayBit;
                    log_puts("ExportDesc array tag = ");
                    log_hex(exportDescTag); log_ln();
                    break;
                }
            }
        }
        if (exportDescTag == 0)
            log_puts("WARNING: AosModules.ExportDesc type descriptor not found\n");
    }

    while (m) {
        log_ln();
        log_puts("--------- MODULE "); log_puts(m->name); log_ln();
        dump_addr(m->base, "Base");
        assert(tell_abs(out) + imageBase == m->base);

        int32_t modBlkSize = aos_newmodule_block_size();

        /* 1) Module descriptor block (protected object) */
        /* Layout: [tag(4)] [protHdr(AosProtOfs bytes)] [172-byte descriptor] [pad] */
        {
            uint8_t modBlk[256]; /* modBlkSize <= 256 */
            assert(modBlkSize <= (int32_t)sizeof(modBlk));
            memset(modBlk, 0, (size_t)modBlkSize);

            /* NewProtRec-style block header (same layout as AosHeap.NewProtRec):
             *   base+0:  tag = base+4 (self-referencing)
             *   base+4:  size-4
             *   base+8:  MinPtrOfs-4 (sentinel)
             *   base+14: flag = -1 (16-bit, marks protected object)
             *   base+4+ProtOfs-4 = base+AosProtOfs: type tag -> Module TD recsize
             */
            {
                uint32_t selfTag = (uint32_t)(m->base + 4);
                modBlk[0] = (uint8_t)selfTag;
                modBlk[1] = (uint8_t)(selfTag >> 8);
                modBlk[2] = (uint8_t)(selfTag >> 16);
                modBlk[3] = (uint8_t)(selfTag >> 24);
                uint32_t sz = (uint32_t)(modBlkSize - 4);
                modBlk[4] = (uint8_t)sz;
                modBlk[5] = (uint8_t)(sz >> 8);
                modBlk[6] = (uint8_t)(sz >> 16);
                modBlk[7] = (uint8_t)(sz >> 24);
                uint32_t sentinel = (uint32_t)(AosMinPtrOfs - 4);
                modBlk[8] = (uint8_t)sentinel;
                modBlk[9] = (uint8_t)(sentinel >> 8);
                modBlk[10] = (uint8_t)(sentinel >> 16);
                modBlk[11] = (uint8_t)(sentinel >> 24);
                /* flag = -1 at offset 14 (16-bit) */
                modBlk[14] = 0xFF;
                modBlk[15] = 0xFF;
                /* Write Module type tag at offset 4+ProtOfs-4 = AosProtOfs
                 * (NewProtRec line 869: SYSTEM.PUT(ptr+(ProtOfs-4), tag)) */
                if (moduleTypeTag != 0) {
                    uint32_t tt = (uint32_t)moduleTypeTag;
                    modBlk[AosProtOfs]   = (uint8_t)(tt);
                    modBlk[AosProtOfs+1] = (uint8_t)(tt >> 8);
                    modBlk[AosProtOfs+2] = (uint8_t)(tt >> 16);
                    modBlk[AosProtOfs+3] = (uint8_t)(tt >> 24);
                }
            }

            /* The 172-byte module descriptor starts at offset 4 + AosProtOfs */
            int32_t dOfs = 4 + AosProtOfs; /* = 52 */

            /* AOS Module descriptor fields (172 bytes).
             * Module = OBJECT (RootObject), RootObject adds 4-byte placeholder
             * at offset 0, shifting all declared fields by 4.
             * Field order follows AosModules.Mod declaration order.
             * BOOLEAN fields (init, published) are 1 byte each.
             *
             *   0: placeholder(4)  4: next(4)  8: name(32)
             *  40: init(1) 41: published(1) [42-43: pad]
             *  44: refcnt(4) 48: sb(4)
             *  52: dataSize(4) 56: constSize(4) 60: codeSize(4) 64: refSize(4)
             *  68: entries(4) 72: commands(4) 76: modules(4) 80: types(4)
             *  84: pointers(4)
             *  88: entry(4) 92: command(4) 96: ptrAdr(4) 100: type(4)
             * 104: module(4) 108: data(4) 112: code(4) 116: refs(4)
             * 120: publics(4) 124: privates(4)
             * 128: imports(4) 132: import(4)
             * 136: nofstrc(4) 140: struct(4)
             * 144: nofreimp(4) 148: reimp(4)
             * 152: export.fp(4) 156: export.adr(4) 160: export.nofExp(4) 164: export.dsc(4)
             * 168: term(4)
             */

            /* Compute sub-array addresses (same logic as load_module_body) */
            int32_t dataSizePad = m->dataSize + ((-m->dataSize) & 7);
            int32_t dataBlkBase = m->base + modBlkSize;
            int32_t arrOfs = dataBlkBase + 28; /* after NewSys header */

            int32_t entryAdr = arrOfs;
            arrOfs += aos_arr_size(m->nofEntries, 4);
            int32_t cmdAdr = arrOfs;
            arrOfs += aos_arr_size(m->nofCmds, AosCommandRecSize);
            int32_t ptrAdr = arrOfs;
            arrOfs += aos_arr_size(m->nofPtrs, 4);
            int32_t typeAdr = arrOfs;
            arrOfs += aos_arr_size(m->nofTds, 4);
            int32_t modAdr = arrOfs;
            arrOfs += aos_arr_size(m->nofImps, 4);
            int32_t dataAdr = arrOfs;
            arrOfs += aos_arr_size(dataSizePad + m->conSize, 1);
            int32_t codeAdr = arrOfs;
            arrOfs += aos_arr_size(m->codeSize, 1);
            int32_t refsAdr = arrOfs;

#define PUT32(buf, off, val) do { \
    uint32_t v_ = (uint32_t)(val); \
    (buf)[(off)+0] = (uint8_t)(v_); \
    (buf)[(off)+1] = (uint8_t)(v_ >> 8); \
    (buf)[(off)+2] = (uint8_t)(v_ >> 16); \
    (buf)[(off)+3] = (uint8_t)(v_ >> 24); \
} while(0)

            /* placeholder (RootObject base, offset 0), already 0 from memset */
            /* next (link) */
            PUT32(modBlk, dOfs + 4, prevmod);
            /* name */
            memcpy(modBlk + dOfs + 8, m->name, 32);
            /* init (BOOLEAN, 1 byte) */
            modBlk[dOfs + 40] = m->init ? 1 : 0;
            /* published (BOOLEAN, 1 byte) */
            modBlk[dOfs + 41] = 1;
            /* refcnt */
            PUT32(modBlk, dOfs + 44, m->refcnt > 0 ? (uint32_t)m->refcnt : 1);
            /* sb */
            PUT32(modBlk, dOfs + 48, (uint32_t)m->sb);
            /* sizes */
            PUT32(modBlk, dOfs + 52, (uint32_t)m->dataSize);
            PUT32(modBlk, dOfs + 56, (uint32_t)m->conSize);
            PUT32(modBlk, dOfs + 60, (uint32_t)m->codeSize);
            PUT32(modBlk, dOfs + 64, (uint32_t)m->refSize);
            /* counts (declaration order: entries, commands, modules, types, pointers) */
            PUT32(modBlk, dOfs + 68, (uint32_t)m->nofEntries);
            PUT32(modBlk, dOfs + 72, (uint32_t)m->nofCmds);
            PUT32(modBlk, dOfs + 76, (uint32_t)m->nofImps);
            PUT32(modBlk, dOfs + 80, (uint32_t)m->nofTds);
            PUT32(modBlk, dOfs + 84, (uint32_t)m->nofPtrs);
            /* array pointers (declaration order: entry, command, ptrAdr, type, module, data, code, refs)
             * +4 skips the tag word so pointer points to array header (AOS convention:
             * tag is at ptr-4, header at ptr, elements at ptr+AosArrHdrSize).
             * This also ensures the GC can read the sub-array's own tag at ptr-4
             * (= sysTag) and handle each sub-array as a SysBlk. */
            PUT32(modBlk, dOfs + 88, (uint32_t)(entryAdr + 4));
            PUT32(modBlk, dOfs + 92, (uint32_t)(cmdAdr + 4));
            PUT32(modBlk, dOfs + 96, (uint32_t)(ptrAdr + 4));
            PUT32(modBlk, dOfs + 100, (uint32_t)(typeAdr + 4));
            PUT32(modBlk, dOfs + 104, (uint32_t)(modAdr + 4));
            PUT32(modBlk, dOfs + 108, (uint32_t)(dataAdr + 4));
            PUT32(modBlk, dOfs + 112, (uint32_t)(codeAdr + 4));
            PUT32(modBlk, dOfs + 116, (uint32_t)(refsAdr + 4));
            /* publics / privates */
            PUT32(modBlk, dOfs + 120, (uint32_t)m->publics);
            PUT32(modBlk, dOfs + 124, (uint32_t)m->privates);
            /* imports (count), import (ptr, NIL for boot modules) */
            PUT32(modBlk, dOfs + 128, (uint32_t)m->nofimp);
            /* import ptr at 132 = 0 (already zeroed) */
            /* nofstrc, struct (ptr, NIL) */
            PUT32(modBlk, dOfs + 136, (uint32_t)m->nofstrc);
            /* struct ptr at 140 = 0 (already zeroed) */
            /* nofreimp at 144 = 0, reimp ptr at 148 = 0 (already zeroed) */
            /* export desc */
            PUT32(modBlk, dOfs + 152, (uint32_t)m->exportTree.fp);
            PUT32(modBlk, dOfs + 156, (uint32_t)m->exportTree.adr);
            PUT32(modBlk, dOfs + 160, (uint32_t)m->exportTree.nofExp);
            /* export.dsc: runtime pointer to the export descriptor array emitted
             * by dump_export.  P = dsc[0].Adr + TagSize (tag lives at Adr, so
             * P-4 = tag).  The array now carries a valid ExportDesc element tag,
             * so the GC can mark it and the dynamic loader can resolve imported
             * symbols' fingerprints/addresses from boot-linked modules. */
            if (m->exportTree.nofExp > 0)
                PUT32(modBlk, dOfs + 164, (uint32_t)(m->exportTree.dsc[0].Adr + TagSize));
            else
                PUT32(modBlk, dOfs + 164, 0);
            /* term at 168 = 0 (already zeroed) */
#undef PUT32

            write_bytes(out, modBlk, (size_t)modBlkSize);
            prevmod = m->modDescAdr;
        }

        /* 2) Data arrays block (NewSys) */
        {
            int32_t dataSizePad = m->dataSize + ((-m->dataSize) & 7);
            int32_t subTotal =
                aos_arr_size(m->nofEntries, 4) +
                aos_arr_size(m->nofCmds, AosCommandRecSize) +
                aos_arr_size(m->nofPtrs, 4) +
                aos_arr_size(m->nofTds, 4) +
                aos_arr_size(m->nofImps, 4) +
                aos_arr_size(dataSizePad + m->conSize, 1) +
                aos_arr_size(m->codeSize, 1) +
                aos_arr_size(m->refSize, 1);
            int32_t blkSize = aos_newsys_block_size(subTotal);
            int32_t modBlkSize2 = aos_newmodule_block_size();
            int32_t blkBase = m->base + modBlkSize2;
            int32_t sysTag = blkBase + 4; /* NewSys tag points to blkBase+4 */
            /* The reported size covers the full span from data block to next module,
             * including exports and type descriptors, so the heap walk can traverse. */
            int32_t fullDataSpan = m->imageSize - modBlkSize2;

            /* NewSys header (28 bytes) */
            write_i32_le(out, sysTag);                  /* tag -> self+4 */
            write_i32_le(out, fullDataSpan - 4);        /* size - 4 */
            write_i32_le(out, AosMinPtrOfs - 4);        /* sentinel */
            write_i32_le(out, 0);                       /* nil */
            write_i32_le(out, 0);                       /* nil */
            write_i32_le(out, 0);                       /* flags = {} */
            write_i32_le(out, sysTag);                  /* SysBlk tag */

            int32_t written = 28; /* bytes written so far in this block */

            /* Helper: write sub-array header + data + padding */
#define EMIT_ARR_HDR(elems, esz) do { \
    write_aos_arr(out, sysTag, (elems), (esz)); \
} while(0)

            /* Entry array */
            EMIT_ARR_HDR(m->nofEntries, 4);
            for (int32_t i = 0; i < m->nofEntries; i++) write_u32_le(out, m->entries[i]);
            { int32_t dataN = m->nofEntries * 4;
              int32_t arrSz = aos_arr_size(m->nofEntries, 4);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

            /* Command array */
            EMIT_ARR_HDR(m->nofCmds, AosCommandRecSize);
            for (int32_t i = 0; i < m->nofCmds; i++) {
                write_bytes(out, m->cmds[i].name, 32);
                /* proc: if has_param, proc=0; else proc=adr */
                write_i32_le(out, m->cmds[i].has_param ? 0 : m->cmds[i].adr);
                /* parproc: if has_param, parproc=adr; else parproc=0 */
                write_i32_le(out, m->cmds[i].has_param ? m->cmds[i].adr : 0);
            }
            { int32_t dataN = m->nofCmds * AosCommandRecSize;
              int32_t arrSz = aos_arr_size(m->nofCmds, AosCommandRecSize);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

            /* Pointer offsets array */
            EMIT_ARR_HDR(m->nofPtrs, 4);
            for (int32_t i = 0; i < m->nofPtrs; i++) write_i32_le(out, m->ptrTab[i]);
            { int32_t dataN = m->nofPtrs * 4;
              int32_t arrSz = aos_arr_size(m->nofPtrs, 4);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

            /* Type descriptor pointers array */
            EMIT_ARR_HDR(m->nofTds, 4);
            for (int32_t i = 0; i < m->nofTds; i++)
                write_i32_le(out, m->tdescs[i]->blockAdr);  /* TypeDesc ptr (= ptr from NewType) */
            { int32_t dataN = m->nofTds * 4;
              int32_t arrSz = aos_arr_size(m->nofTds, 4);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

            /* Imports (module pointers) array */
            EMIT_ARR_HDR(m->nofImps, 4);
            for (int32_t i = 0; i < m->nofImps; i++)
                write_i32_le(out, m->imports[i]->modDescAdr);
            { int32_t dataN = m->nofImps * 4;
              int32_t arrSz = aos_arr_size(m->nofImps, 4);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

            /* Data + Const array.
             * Layout: [data(dataSize)] [const(conSize)] [padding]
             * sb = dataArrAdr + AosArrHdrSize + 4 + dataSize (boundary between data and const).
             * Data uses negative offsets from sb, const uses non-negative offsets. */
            EMIT_ARR_HDR(dataSizePad + m->conSize, 1);
            write_bytes(out, m->data, (size_t)(m->dataSize + m->conSize));
            { int32_t dataN = dataSizePad + m->conSize;
              int32_t gap = dataSizePad - m->dataSize;
              if (gap > 0) write_zeros(out, gap);
              int32_t arrSz = aos_arr_size(dataN, 1);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

            /* Code array */
            EMIT_ARR_HDR(m->codeSize, 1);
            write_bytes(out, m->code, (size_t)m->codeSize);
            { int32_t dataN = m->codeSize;
              int32_t arrSz = aos_arr_size(m->codeSize, 1);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

            /* Refs array */
            EMIT_ARR_HDR(m->refSize, 1);
            if (m->refSize > 0) write_bytes(out, m->refs, (size_t)m->refSize);
            { int32_t dataN = m->refSize;
              int32_t arrSz = aos_arr_size(m->refSize, 1);
              int32_t pad = arrSz - AosArrHdrSize - 4 - dataN;
              if (pad > 0) write_zeros(out, pad);
              written += arrSz; }

#undef EMIT_ARR_HDR

            /* Pad remaining NewSys block to blkSize */
            int32_t blkPad = blkSize - 28 - subTotal;
            if (blkPad > 0) write_zeros(out, blkPad);
        }

        /* 3) Export padding + export dump */
        {
            /* Use expAdr from load_module_body to stay consistent */
            int32_t next = m->expAdr;

            /* export padding + sentinel tag slot */
            write_bytes(out, padding, (size_t)(m->expPadding + 4));
            next += 4; /* advance past sentinel to expAdr+4 (32-aligned) */
            assert(((uint32_t)next % 32) == 0);
            /* Export arrays carry the real AosModules.ExportDesc element tag
             * (with ArrayBit) so the GC can mark them like NewArr-built arrays. */
            dump_export(out, &m->exportTree, &next, exportDescTag);

            /* types, next points 4 bytes into the tag-slot reserved by
             * expPadding+4; back up both the address tracker AND the file
             * position so that dump_types writes the type-block tag into
             * the pre-allocated sentinel slot. */
            next -= 4;
            fseek(out, -4, SEEK_CUR);
            dump_types(out, m, &next);
        }

        /* 4) Pad to block-aligned imageSize */
        {
            int32_t curFilePos = (int32_t)tell_abs(out);
            int32_t expectedEnd = m->base + m->imageSize - imageBase;
            if (expectedEnd > curFilePos)
                write_zeros(out, expectedEnd - curFilePos);
        }

        m = m->link;
    }
}


static void build_image(const char *fileName, int32_t entryPoint, int32_t base, bool multiboot, bool enable_stack) {
    log_puts("Building image : ");
    log_puts(fileName); log_puts("  "); log_ln();
    log_hex(base); log_puts(" image start, 28+32 bytes for alignment and header"); log_ln(); log_ln();

    FILE *out = fopen(fileName, "wb+");
    if (!out) {
        log_close();
        fprintf(stderr, "bootlinker: failed to create %s: %s\n", fileName, strerror(errno));
        exit(1);
    }

    /* initial header padding */
    write_bytes(out, padding, 28 + 32);

    dump_modules(out);

    /* AOS: Patch root in the image file via seek (after dump_modules wrote the data).
     * root must point to the LAST module (Publish prepends, so root = tail of chain). */
    {
        Module *modsM = find_module_by_name("AosModules");
        if (modsM && modsM->refs && modsM->refSize > 0) {
            int32_t rootOfs = aos_var_by_name(modsM->refs, modsM->refSize, "root");
            if (rootOfs != 0) {
                Module *last = objectList;
                while (last && last->link) last = last->link;
                int32_t rootVal = last ? last->modDescAdr : 0;
                int32_t fileOfs = modsM->sb + rootOfs - base;
                long savedPos = ftell(out);
                seek_abs(out, fileOfs);
                write_i32_le(out, rootVal);
                fseek(out, savedPos, SEEK_SET);
                log_puts("Patched AosModules.root at sb+"); log_int(rootOfs);
                log_puts(" -> "); log_hex(rootVal);
                log_puts(" (file offset "); log_hex(fileOfs); log_puts(")\n");
            } else {
                log_puts("WARNING: AosModules.root not found in refs\n");
            }
        }
    }

    int32_t ep = entryPoint;
    int32_t initCodeEntry = ep + 28; /* init code starts after NewSys header (7 * 4 = 28 bytes) */
    int32_t stack_size = enable_stack ? stackSize : 0;
    dump_init_calls(out, &ep, stack_size, base, multiboot);

    /* AOS: write heap end address at EndBlockOfs (0x38) from image base.
     * The kernel reads this in AosMemory.InitPages and GetStaticHeap.
     * freeAdr must satisfy: freeAdr MOD StaticBlockSize = StaticBlockSize-4 (i.e. MOD 32 = 28). */
    {
        int32_t freeAdr = ep; /* ep is address past init code block */
        int32_t r = freeAdr % 32;
        if (r < 0) r += 32;
        if (r <= 28)
            freeAdr += (28 - r);
        else
            freeAdr += (32 - r + 28);
        /* Pad the image file to cover up to freeAdr */
        int32_t curFileEnd = (int32_t)tell_abs(out);
        int32_t neededFileEnd = freeAdr - base;
        if (neededFileEnd > curFileEnd) {
            write_zeros(out, neededFileEnd - curFileEnd);
        }
        /* Write freeAdr at file offset EndBlockOfs (0x38) */
        seek_abs(out, 0x38);
        write_i32_le(out, freeAdr);
        fseek(out, 0, SEEK_END); /* back to end */
        log_puts("EndBlockOfs (0x38): freeAdr = "); log_hex(freeAdr);
        log_puts(" (MOD 32 = "); log_int(freeAdr % 32); log_puts(")"); log_ln();
    }

    int32_t size = (int32_t)tell_abs(out);

    if (multiboot && arch->PatchMultibootHeader(out, base, initCodeEntry, size)) {
        /* Multiboot header written (i386) */
    } else {
        /* Standard Native Oberon header (always for non-i386, or when --multiboot not set) */
        patch_header(out, base, ep, size);
    }

    fclose(out);

    /* Log sysfix summary */
    for (int i = 0; i <= copyarraySF; i++) {
        if (SysFix[i].command[0]) {
            log_puts(SysFix[i].name); log_puts(" is "); log_puts(SysFix[i].module); log_puts("."); log_puts(SysFix[i].command); log_puts(" "); log_hex(SysFix[i].adr); log_ln();
        }
    }
}

/* LoadModule / Load */

static void dump_module_symbols(Module *mod) {
    printf("=== Symbols for module: %s ===\n", mod->name);

    if (mod->refSize == 0 || !mod->refs) {
        printf("  (No refs section found! The module was likely compiled without symbol info.)\n");
        printf("=================================\n\n");
        return;
    }

    int32_t i = 0;
    int32_t m = mod->refSize;
    uint8_t ch = mod->refs[i++];

    /* F8 and F9 indicate the start of a procedure or the module's main scope */
    while ((i < m) && ((ch == 0xF8) || (ch == 0xF9))) {
        int32_t ofs = 0;
        get_num_from_refs(mod->refs, &i, &ofs);
        if (ch == 0xF9) {
            int32_t t = 0;
            get_num_from_refs(mod->refs, &i, &t);
            i += 3; /* RetType, procLev, slFlag */
        }

        /* Read Procedure Name */
        char name[256];
        int32_t j = 0;
        do {
            ch = mod->refs[i++];
            if (j < 255) name[j++] = (char)ch;
        } while (ch != 0);
        name[j] = '\0';

        printf("[Proc] %s (offset: %d)\n", name[0] == '\0' ? "<ModuleBody>" : name, ofs);

        /* Read Variables in this scope */
        if (i < m) {
            ch = mod->refs[i++];
            /* 1=VAR, 2=VAR Param, 3=Value Param */
            while ((i < m) && (ch >= 0x01) && (ch <= 0x03)) {
                int mode = ch;
                ch = mod->refs[i++];
                if ((ch >= 0x81) || (ch == 0x16) || (ch == 0x1D)) {
                    int32_t t = 0;
                    get_num_from_refs(mod->refs, &i, &t);
                }
                int32_t vofs = 0;
                get_num_from_refs(mod->refs, &i, &vofs);

                j = 0;
                do {
                    ch = mod->refs[i++];
                    if (j < 255) name[j++] = (char)ch;
                } while (ch != 0);
                name[j] = '\0';

                printf("    [Var ] %s (mode: %d, offset: %d)\n", name, mode, vofs);

                if (i < m)
                    ch = mod->refs[i++];
            }
        }
    }
    printf("=================================\n\n");
}

static void load_module_body(FILE *f, Module *m, int32_t *base) {
    int32_t symSize = read_num(f);
    if (symSize < 0)
        halt_msg("symSize negative");
    if (fseek(f, symSize, SEEK_CUR) != 0)
        halt_msg("failed to skip sym section");

    int16_t nofDataLinks = 0;
    int16_t nofLinks = 0;

    read_header(f, m, &nofDataLinks, &nofLinks);
    read_entry(f, m);
    read_cmd(f, m);
    read_ptr(f, m);
    read_import(f, m);

    DataLinkEntry *dataLinks = read_data_links(f, m, nofDataLinks);
    LinkEntry *links = read_links(f, m, nofLinks);

    read_data_const(f, m);
    read_export(f, m);
    read_code(f, m);

    /* AOS image layout computation */
    m->base = *base;
    insert_module_sorted(m);

    /* 1) Module descriptor block (NewModule – protected object) */
    int32_t modBlkSize = aos_newmodule_block_size(); /* 224 */
    m->modDescAdr = m->base + 4 + AosProtOfs;
    m->imageSize = modBlkSize;

    /* 2) Data arrays block (AllocateModule – NewSys wrapping sub-arrays) */
    int32_t dataSizePad = m->dataSize + ((-m->dataSize) & 7); /* round up to 8 */
    int32_t subTotal =
        aos_arr_size(m->nofEntries, 4) +
        aos_arr_size(m->nofCmds, AosCommandRecSize) +
        aos_arr_size(m->nofPtrs, 4) +
        aos_arr_size(m->nofTds, 4) +
        aos_arr_size(m->nofImps, 4) +
        aos_arr_size(dataSizePad + m->conSize, 1) +
        aos_arr_size(m->codeSize, 1) +
        aos_arr_size(m->refSize, 1);
    int32_t dataBlkSize = aos_newsys_block_size(subTotal);

    /* Compute sub-array offsets inside the data block */
    int32_t dataBlkBase = m->base + modBlkSize; /* start of NewSys block */
    int32_t arrOfs = dataBlkBase + 28; /* first sub-array (after NewSys header) */

    /* entry */
    arrOfs += aos_arr_size(m->nofEntries, 4);
    /* command */
    arrOfs += aos_arr_size(m->nofCmds, AosCommandRecSize);
    /* ptrAdr */
    arrOfs += aos_arr_size(m->nofPtrs, 4);
    /* type */
    arrOfs += aos_arr_size(m->nofTds, 4);
    /* module (imports) */
    arrOfs += aos_arr_size(m->nofImps, 4);
    /* data+const */
    int32_t dataArrAdr = arrOfs;
    arrOfs += aos_arr_size(dataSizePad + m->conSize, 1);
    /* code */
    int32_t codeArrAdr = arrOfs;
    arrOfs += aos_arr_size(m->codeSize, 1);
    /* refs */
    int32_t refsArrAdr = arrOfs;
    (void)refsArrAdr; /* used in dump_modules */

    /* OP2 convention: sb = boundary between data and const sections.
     * Data variables use negative offsets (sb-dataSize..sb-1),
     * const variables use non-negative offsets (sb..sb+conSize-1).
     *
     * NOTE: write_aos_arr writes 20 bytes = tag(4) + header(AosArrHdrSize=16).
     * xxxArrAdr points to the tag position, so data starts at xxxArrAdr + AosArrHdrSize + 4. */
    m->sb = dataArrAdr + AosArrHdrSize + 4 + m->dataSize;
    m->codeBase = codeArrAdr + AosArrHdrSize + 4;
    m->refBase = refsArrAdr + AosArrHdrSize + 4;

    m->imageSize += dataBlkSize;

    /* 3) Exports */
    m->expAdr = align_up(m->base + m->imageSize + 4, Boundary) - 4;
    m->expPadding = m->expAdr - m->base - m->imageSize;
    m->expSize = 0;
    m->imageSize += m->expPadding + 4; /* +4 for sentinel tag slot written before exports */
    assign_export_sizes(&m->exportTree, m);
    m->imageSize += m->expSize;

    /* ReadUse uses size info */
    read_use(f, m, dataLinks);

    /* 4) Type descriptors – typeTableAdr is 4 less than imageSize because
       dump_modules applies next -= 4 after exports (the sentinel tag gap) */
    m->typeTableAdr = m->base + m->imageSize - 4;
    m->typeTableSize = 0;
    read_type(f, m);
    m->imageSize += m->typeTableSize;

    read_ref(f, m);

    if (res == done) {
        for (int32_t i = newSF; i <= copyarraySF; i++) {
            if (strcmp(SysFix[i].module, m->name) == 0 && SysFix[i].command[0]) {
                SysFix[i].adr = m->codeBase + find_adr(m, SysFix[i].command, Proc);
            }
        }
        for (int32_t i = f64addSF; i < MaxSF; i++) {
            if (strcmp(SysFix[i].module, m->name) == 0 && SysFix[i].command[0]) {
                SysFix[i].adr = m->codeBase + find_adr(m, SysFix[i].command, Proc);
            }
        }
        if (strcmp(SysFix[CurProcSF].module, m->name) == 0 && SysFix[CurProcSF].command[0]) {
            SysFix[CurProcSF].adr = m->sb + find_adr(m, SysFix[CurProcSF].command, Var);
        }

        fix_entry(m);
        fix_cmd(m);
        fix_ptr(m);
        fix_data_links(m, dataLinks);
        fixup_links(m, links, nofLinks, dataLinks);
        patch_newrec_for_active_objects(m);

        if (arch == &arch_i386)
            put_dword(m->data + m->dataSize, 0, m->modDescAdr);

        init_types(m);
        m->init = true;
        add_init_point(m->codeBase, m);

        /* Round up imageSize to AosBlockSize so the heap walk can traverse
         * from this module's data block to the next module's descriptor block.
         * The data block's reported size will cover exports and type descriptors. */
        m->imageSize = (m->imageSize + AosBlockSize - 1) & ~(AosBlockSize - 1);
        *base = *base + m->imageSize;
    } else {
        halt_msg("LoadModule failed");
    }

    /* cleanup temporary link tables */
    if (dataLinks) {
        for (int16_t i = 0; i < nofDataLinks; i++) free(dataLinks[i].offset);
        free(dataLinks);
    }
    free(links);
}

const char *get_extension(const char *s) {
    const char *last_dot = NULL;
    const char *last_sep = NULL;
    for (const char *p = s; *p; ++p) {
        if (*p == '/' || *p == '\\') last_sep = p;
        else if (*p == '.') last_dot = p;
    }
    return (last_dot && (!last_sep || last_dot > last_sep)) ? last_dot : NULL;
}

static void load_module(Module **m_out, const char *name, int32_t *base) {
    Module *m = find_module(name);
    if (!m) {
        char fname[1024];
        if( get_extension(name) == NULL && strchr(name,'/') == NULL && strchr(name, '\\') == NULL )
        {
            if( modulePath )
            {
                const int pathLen = strlen(modulePath);
                const int nameLen = strlen(name);
                if( pathLen + 2 + nameLen + strlen(extension) > sizeof(fname) )
                    halt_msg("path + module name + extension too long");
                strcpy(fname, modulePath);
                char* str = fname + pathLen;
                if( *str != '/' && *str != '\\' )
                    (*str++) = '/';
                strcpy(str, name);
                str += nameLen;
                strcpy(str, extension);
                log_puts("module "); log_puts(name); log_puts(" in file ");
                log_puts(fname); log_ln();
            }else
                str_concat(name, extension, fname, sizeof(fname));
        }else
            halt_msg("expecting module names, not file paths");

        FILE *f = fopen(fname, "rb");
        if (!f) {
            err_msg(fileNotFound, name);
            *m_out = NULL;
            return;
        }

        uint8_t tag = read_u8(f);
        if (tag != 0xBB) {
            fclose(f);
            err_msg(invalidObjFile, name);
            *m_out = NULL;
            return;
        }

        m = (Module *)calloc(1, sizeof(Module));
        if (!m)
            halt_msg("out of memory (Module)");
        m->import = (int32_t *)calloc(DefMaxImport, sizeof(int32_t));
        m->strct = (int32_t *)calloc(DefMaxStruct, sizeof(int32_t));
        m->reimp = (int32_t *)calloc(DefMaxReimp, sizeof(int32_t));
        m->nofImps = -1;

        uint8_t ver = read_u8(f);
        if (ver != OFVersion) {
            fclose(f);
            err_msg(invalidObjFile, name);
            *m_out = NULL;
            return;
        }

        load_module_body(f, m, base);
        fclose(f);
    } else {
        if (!m->init) {
            err_msg(cyclicImport, name);
            *m_out = NULL;
            return;
        }
    }

    *m_out = m;
}

/* CLI */

typedef struct {
    const char *output;
    int32_t base;
    const char *log;
    const char *obj_suffix;
    const char *command;
    const char **modules;
    int module_count;
    const char *sysfix_overrides[MaxSF];
    int multiboot;
    int enable_stack;
    bool base_given;
} Options;

static int sysfix_index_by_name(const char *name) {
    for (int i = 0; i < MaxSF; i++) {
        if (SysFix[i].name[0] && strcmp(SysFix[i].name, name) == 0) return i;
    }
    return -1;
}

static void apply_sysfix_overrides(const Options *opt) {
    for (int i = 0; i < MaxSF; i++) {
        const char *ov = opt->sysfix_overrides[i];
        if (!ov)
            continue;
        char mod[64], proc[64];
        extract_names(ov, mod, sizeof(mod), proc, sizeof(proc));
        memset(SysFix[i].module, 0, sizeof(SysFix[i].module));
        memcpy(SysFix[i].module, mod, sizeof(SysFix[i].module) - 1);
        memset(SysFix[i].command, 0, sizeof(SysFix[i].command));
        memcpy(SysFix[i].command, proc, sizeof(SysFix[i].command) - 1);
    }
}

static void usage(FILE *out) {
    fprintf(out,
            "usage: aosbootlinker [options] <Module1> <Module2> ...\n"
            "\n"
            "Options:\n"
            "  --arch <target>              Target architecture: i386, arm32, rv32 (default: i386)\n"
            "  -o <output>                  Name of the output file (default: image.bin)\n"
            "  --path <path>                Path where the object files of the listed modules are (default: current directory)\n"
            "  --base <hex>                 The base address (default: 0x10000 for arm32/rv32, 0x100000 for i386)\n"
            "  --obj-suffix <suffix>        Object file suffix (default: .Obj)\n"
            "  --log <path>                 Log path (default: <output>.Link)\n"
            "  --command <Module.Proc>      Extra init-call point (like /command)\n"
            "  --multiboot                  Enable boot info passing (pushes boot-info register;\n"
            "                                 Multiboot header on i386, device tree on arm32/rv32)\n"
            "  --enable-stack               Reserve and initialize the stack\n"
            "  --stack-size <bytes>         Stack size in bytes (default: 8192)\n"
            "  --ram-size <bytes>           RAM size hint for image header (arm32/rv32)\n"
            "  --autofix                    Prepopulate sysfix targets from Kernel module\n"
            "  --sysfix <name>=<Mod.Proc>   Override sysfix target (e.g. new=Kernel.NewRec)\n"
            "  --hyp-to-svc                 Emit HYP->SVC mode switch in preamble (RPi 2/3)\n"
            "  --core-parking               Park secondary cores in WFE loop (RPi 2/3)\n"
            "  --debug-loop                 Emit register-based infinite loop at the very start\n"
            "                                 (Escape via GDB: set $eax=0 [i386], $r3=0 [arm32], $x5=0 [rv32])\n"
            "  --trace / --no-trace         Enable/disable Trace logging\n"
            "  --trace-more                 Enable TraceMore logging\n");
}

static bool parse_hex_i32(const char *s, int32_t *out) {
    if (!s || !*s) return false;
    errno = 0;
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 16);
    if (errno != 0 || !end || *end != 0 || v > 0xFFFFFFFFUL)
        return false;
    *out = (int32_t)(uint32_t)v;
    return true;
}

static Options parse_args(int argc, char **argv) {
    Options opt;
    memset(&opt, 0, sizeof(opt));
    opt.base = -1;
    opt.base_given = false;

    /* allocate module array */
    const char **mods = (const char **)calloc((size_t)argc, sizeof(const char *));
    int modCount = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];

        if (strcmp(a, "--arch") == 0 && i + 1 < argc) {
            const char *name = argv[++i];
            if (strcmp(name, "i386") == 0)
                arch = &arch_i386;
            else if (strcmp(name, "arm32") == 0 )
                arch = &arch_arm32;
            else if (strcmp(name, "rv32") == 0)
                arch = &arch_rv32;
            else {
                fprintf(stderr, "Error: unknown architecture '%s'\n", name);
                fprintf(stderr, "       supported: i386, arm32, rv32\n");
                exit(2);
            }
        } else if (strcmp(a, "-o") == 0 && i + 1 < argc) {
            opt.output = argv[++i];
        } else if (strcmp(a, "--base") == 0 && i + 1 < argc) {
            if (!parse_hex_i32(argv[++i], &opt.base))
                halt_msg("invalid --base");
            opt.base_given = true;
        } else if (strcmp(a, "--log") == 0 && i + 1 < argc) {
            opt.log = argv[++i];
        } else if (strcmp(a, "--autofix") == 0 && i + 1 < argc) {
            // NOP, just here to be eaten without error
        } else if (strcmp(a, "--path") == 0 && i + 1 < argc) {
            modulePath = argv[++i];
        } else if (strcmp(a, "--obj-suffix") == 0 && i + 1 < argc) {
            opt.obj_suffix = argv[++i];
        } else if (strcmp(a, "--command") == 0 && i + 1 < argc) {
            opt.command = argv[++i];
        } else if (strcmp(a, "--multiboot") == 0) {
            opt.multiboot = true;
            } else if (strcmp(a, "--enable-stack") == 0) {
                opt.enable_stack = true;
            } else if (strcmp(a, "--stack-size") == 0 && i + 1 < argc) {
                errno = 0;
                char *end = NULL;
                long v = strtol(argv[++i], &end, 0);
                if (errno != 0 || !end || *end != 0 || v <= 0)
                    halt_msg("invalid --stack-size");
                stackSize = (int32_t)v;
        } else if (strcmp(a, "--ram-size") == 0 && i + 1 < argc) {
            errno = 0;
            char *end = NULL;
            long v = strtol(argv[++i], &end, 0);
            if (errno != 0 || !end || *end != 0 || v <= 0)
                halt_msg("invalid --ram-size");
            ramSize = (int32_t)v;
        } else if (strcmp(a, "--sysfix") == 0 && i + 1 < argc) {
            const char *kv = argv[++i];
            const char *eq = strchr(kv, '=');
            if (!eq)
                halt_msg("--sysfix expects name=Module.Proc");
            char key[64];
            size_t klen = (size_t)(eq - kv);
            if (klen >= sizeof(key))
                klen = sizeof(key) - 1;
            memcpy(key, kv, klen);
            key[klen] = 0;
            int idx = sysfix_index_by_name(key);
            if (idx < 0)
                halt_msg("unknown sysfix name");
            opt.sysfix_overrides[idx] = eq + 1;
        } else if (strcmp(a, "--hyp-to-svc") == 0) {
            hypToSvc = true;
        } else if (strcmp(a, "--core-parking") == 0) {
            coreParking = true;
        } else if (strcmp(a, "--debug-loop") == 0) {
            debugLoop = true;
        } else if (strcmp(a, "--no-refs") == 0) {
            includeRefs = false;
        } else if (strcmp(a, "--trace") == 0) {
            Trace = true;
        } else if (strcmp(a, "--no-trace") == 0) {
            Trace = false;
        } else if (strcmp(a, "--trace-more") == 0) {
            TraceMore = true;
        } else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage(stdout);
            exit(0);
        } else if (a[0] == '-') {
            usage(stderr);
            halt_msg("unknown option");
        } else {
            mods[modCount++] = a;
        }
    }

    if( !opt.base_given ) {
        if( opt.multiboot ) {
            /* ARM32/RV32 QEMU -kernel loads at 0x10000; i386 multiboot at 0x100000 */
            if( arch == &arch_arm32 || arch == &arch_rv32 )
                opt.base = 0x10000;
            else
                opt.base = 0x100000;
        } else {
            fprintf(stderr, "Error: --base is required when not using --multiboot\n");
        }
    }

    if( opt.output == 0 )
        opt.output = "image.bin";

    opt.modules = mods;
    opt.module_count = modCount;

    return opt;
}

/* Main */

int main(int argc, char **argv) {
    /* Endianness check: DumpModuleDesc is written as raw bytes, must be LE */
    {
        uint32_t endian_test = 1;
        if (*(uint8_t *)&endian_test != 1) {
            fprintf(stderr, "aosbootlinker: this tool requires a little-endian host\n");
            return 1;
        }
    }

    initialise();

    Options opt = parse_args(argc, argv);
    if (!opt.output || (!opt.base_given && !opt.multiboot) || opt.module_count == 0) {
        usage(stderr);
        return 2;
    }

    if (opt.obj_suffix) {
        snprintf(extension, sizeof(extension), "%s", opt.obj_suffix);
    }

    if (((uint32_t)opt.base % PageSize) != 0) {
        halt_msg("Image base must be a multiple of machine memory page size");
    }

    if (opt.multiboot && !opt.enable_stack) {
        fprintf(stderr, "Error: --multiboot requires --enable-stack\n");
        return 2;
    }

    apply_sysfix_overrides(&opt);

    /* Open log early if requested */
    if (opt.log) {
        log_open(opt.log);
    } else {
        /* Open default log file if none was specified */
        log_stdout();
    }

    imageBase = opt.base;
    imageSize = 0;

    int32_t base = imageBase + 28 + 32;

    /* load modules in the provided order */
    for (int i = 0; i < opt.module_count; i++) {
        Module *m = NULL;
        load_module(&m, opt.modules[i], &base);
        if (res != done) {
            log_close();
            return 1;
        }
    }

    /* optional extra init-call (/command equivalent) */
    if (opt.command) {
        char mod[64], proc[64];
        extract_names(opt.command, mod, sizeof(mod), proc, sizeof(proc));
        Module *object = find_module(mod);
        if (!object)
            halt_msg("Module in --command not included in image");
        int32_t i = 0;
        while (i < object->nofCmds && strcmp(object->cmds[i].name, proc) != 0) i++;
        if (i < object->nofCmds) {
            add_init_point(object->cmds[i].adr, NULL);
        } else {
            halt_msg("Procedure in --command not found");
        }
    }

    /* Detect protected types (those with EXCLUSIVE methods) across all modules.
     * Must run after all modules loaded so SysFix[LockSF] is resolved. */
    detect_protected_types();

    /* imageSize tracks total image extent relative to imageBase.
     * load_module_body updates *base but not the global imageSize,
     * so we must sync it here from the running base pointer. */
    imageSize = base - imageBase;

    int32_t stack_size = 0;
    if (opt.enable_stack) {
        stack_size = stackSize;
        imageSize += stack_size;
    }

    /* Build the output image */
    build_image(opt.output, base, imageBase, opt.multiboot, opt.enable_stack);

    log_close();
    free((void *)opt.modules);
    return 0;
}
