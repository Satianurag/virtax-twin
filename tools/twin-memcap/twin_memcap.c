/*
 * twin-memcap 1.0.0 — full-zero LiME memory acquisition from /proc/kcore.
 *
 * Emits a LiME v1 image for every byte of every System RAM range reported by
 * /proc/iomem that is readable through /proc/kcore ELF PT_LOAD segments,
 * including all-zero pages (no zero-page elision). The output size is
 * deterministic: sum(System RAM) + 32 * record_count.
 *
 * Modes:
 *   twin-memcap --version
 *   twin-memcap inspect
 *   twin-memcap acquire <out.lime>
 *   twin-memcap check-zero <start_hex_or_dec> <end> [<start> <end> ...]
 *
 * This is a small, auditable reader for the same /proc/iomem + /proc/kcore
 * source AVML uses (see Microsoft AVML src/iomem.rs, src/snapshot.rs,
 * src/image.rs). It is built static for x86-64 Linux.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define VERSION "1.0.0"
#define LIME_MAGIC 0x4c694d45u /* "LiME" little-endian u32 */
#define LIME_VERSION 1u
#define PAGE_SIZE 4096u
#define IO_CHUNK (1024u * 1024u)

typedef struct {
    uint64_t start; /* inclusive */
    uint64_t end;   /* inclusive */
} range_t;

typedef struct {
    uint64_t start; /* inclusive physical */
    uint64_t end;   /* inclusive physical */
    uint64_t offset; /* file offset of start in /proc/kcore */
} segment_t;

typedef struct {
    range_t *items;
    size_t len;
    size_t cap;
} range_vec_t;

typedef struct {
    segment_t *items;
    size_t len;
    size_t cap;
} segment_vec_t;

static void die(const char *msg) {
    fprintf(stderr, "twin-memcap: %s\n", msg);
    exit(1);
}

static void die_errno(const char *what) {
    fprintf(stderr, "twin-memcap: %s: %s\n", what, strerror(errno));
    exit(1);
}

static void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n);
    if (!q) die("out of memory");
    return q;
}

static void rv_push(range_vec_t *v, uint64_t s, uint64_t e) {
    if (s > e) return;
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 16;
        v->items = xrealloc(v->items, v->cap * sizeof(range_t));
    }
    v->items[v->len].start = s;
    v->items[v->len].end = e;
    v->len++;
}

static void sv_push(segment_vec_t *v, uint64_t s, uint64_t e, uint64_t off) {
    if (s > e) return;
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 16;
        v->items = xrealloc(v->items, v->cap * sizeof(segment_t));
    }
    v->items[v->len].start = s;
    v->items[v->len].end = e;
    v->items[v->len].offset = off;
    v->len++;
}

static int cmp_range(const void *a, const void *b) {
    const range_t *x = a, *y = b;
    if (x->start < y->start) return -1;
    if (x->start > y->start) return 1;
    if (x->end < y->end) return -1;
    if (x->end > y->end) return 1;
    return 0;
}

static int cmp_segment(const void *a, const void *b) {
    const segment_t *x = a, *y = b;
    if (x->start < y->start) return -1;
    if (x->start > y->start) return 1;
    if (x->end < y->end) return -1;
    if (x->end > y->end) return 1;
    return 0;
}

/* Parse /proc/iomem System RAM lines into merged inclusive ranges. */
static range_vec_t read_system_ram(void) {
    range_vec_t out = {0};
    FILE *f = fopen("/proc/iomem", "r");
    if (!f) die_errno("cannot open /proc/iomem");
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    const char *suffix = " : System RAM";
    size_t slen = strlen(suffix);
    while ((n = getline(&line, &cap, f)) != -1) {
        if (n > 0 && line[n - 1] == '\n') line[--n] = '\0';
        if (n > 0 && line[n - 1] == '\r') line[--n] = '\0';
        if (line[0] == ' ') continue;
        if ((size_t)n < slen || strcmp(line + n - slen, suffix) != 0) continue;
        unsigned long long s = 0, e = 0;
        if (sscanf(line, "%llx-%llx", &s, &e) != 2) {
            free(line);
            fclose(f);
            die("cannot parse /proc/iomem System RAM line");
        }
        if (s == 0 && e == 0) {
            free(line);
            fclose(f);
            die("/proc/iomem System RAM range is 0-0 (need CAP_SYS_ADMIN)");
        }
        rv_push(&out, (uint64_t)s, (uint64_t)e);
    }
    free(line);
    fclose(f);
    if (out.len == 0) die("no System RAM ranges in /proc/iomem");
    qsort(out.items, out.len, sizeof(range_t), cmp_range);
    /* merge overlapping or adjacent inclusive ranges */
    size_t w = 0;
    for (size_t i = 0; i < out.len; i++) {
        if (w == 0) {
            out.items[w++] = out.items[i];
            continue;
        }
        range_t *last = &out.items[w - 1];
        if (out.items[i].start <= last->end || out.items[i].start == last->end + 1) {
            if (out.items[i].end > last->end) last->end = out.items[i].end;
        } else {
            out.items[w++] = out.items[i];
        }
    }
    out.len = w;
    return out;
}

/* Parse /proc/kcore PT_LOAD segments into physical ranges + file offsets. */
static segment_vec_t read_kcore_segments(void) {
    segment_vec_t out = {0};
    int fd = open("/proc/kcore", O_RDONLY);
    if (fd < 0) die_errno("cannot open /proc/kcore");
    Elf64_Ehdr eh;
    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh)) die_errno("cannot read /proc/kcore ELF header");
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_ident[EI_CLASS] != ELFCLASS64) {
        close(fd);
        die("/proc/kcore is not an ELF64 file");
    }
    if (eh.e_phentsize != sizeof(Elf64_Phdr)) {
        close(fd);
        die("unexpected ELF program header size in /proc/kcore");
    }
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr ph;
        off_t off = (off_t)(eh.e_phoff + (uint64_t)i * eh.e_phentsize);
        if (pread(fd, &ph, sizeof(ph), off) != (ssize_t)sizeof(ph)) die_errno("cannot read /proc/kcore program header");
        if (ph.p_type != PT_LOAD) continue;
        if (ph.p_memsz == 0) continue;
        if (ph.p_paddr == UINT64_MAX || ph.p_paddr == 0xffffffffULL) continue;
        uint64_t start = ph.p_paddr;
        uint64_t end;
        if (ph.p_memsz - 1 > UINT64_MAX - start) continue;
        end = start + (ph.p_memsz - 1);
        sv_push(&out, start, end, ph.p_offset);
    }
    close(fd);
    if (out.len == 0) die("no usable PT_LOAD segments in /proc/kcore");
    qsort(out.items, out.len, sizeof(segment_t), cmp_segment);
    return out;
}

static const segment_t *find_segment_covering(const segment_vec_t *segs,
                                               uint64_t s, uint64_t e) {
    const segment_t *best = NULL;
    for (size_t i = 0; i < segs->len; i++) {
        const segment_t *sg = &segs->items[i];
        if (sg->start <= s && e <= sg->end) {
            if (!best || sg->end > best->end) best = sg;
        }
    }
    return best;
}

/* Probe /dev/mem for a System RAM gap not mapped by /proc/kcore (low 1 MiB
 * under CONFIG_STRICT_DEVMEM). Returns 1 if both ends are readable. */
static int devmem_can_read(uint64_t s, uint64_t e) {
    int fd = open("/dev/mem", O_RDONLY);
    if (fd < 0) return 0;
    unsigned char b = 0;
    int ok = pread(fd, &b, 1, (off_t)s) == 1 && pread(fd, &b, 1, (off_t)e) == 1;
    close(fd);
    return ok;
}

/* Partition every System RAM range into non-overlapping inclusive records:
 * pieces covered by a /proc/kcore PT_LOAD segment (choosing the segment with
 * the largest end when kcore segments overlap) plus gaps readable through
 * /dev/mem. Gaps readable through neither are listed in `unreadable`. */
static range_vec_t build_records(const range_vec_t *ram,
                                 const segment_vec_t *segs,
                                 range_vec_t *devmem_ranges,
                                 range_vec_t *unreadable) {
    range_vec_t rec = {0};
    for (size_t i = 0; i < ram->len; i++) {
        uint64_t cur = ram->items[i].start;
        uint64_t re = ram->items[i].end;
        while (cur <= re) {
            const segment_t *best = NULL;
            for (size_t j = 0; j < segs->len; j++) {
                const segment_t *sg = &segs->items[j];
                if (sg->start <= cur && cur <= sg->end) {
                    if (!best || sg->end > best->end) best = sg;
                }
            }
            if (best) {
                uint64_t e = best->end < re ? best->end : re;
                rv_push(&rec, cur, e);
                if (e == UINT64_MAX) break;
                cur = e + 1;
                continue;
            }
            uint64_t gap_end = re;
            for (size_t j = 0; j < segs->len; j++) {
                const segment_t *sg = &segs->items[j];
                if (sg->start > cur && sg->start <= re) {
                    uint64_t cand = sg->start - 1;
                    if (cand < gap_end) gap_end = cand;
                }
            }
            if (devmem_can_read(cur, gap_end)) {
                rv_push(&rec, cur, gap_end);
                rv_push(devmem_ranges, cur, gap_end);
            } else {
                rv_push(unreadable, cur, gap_end);
            }
            if (gap_end == UINT64_MAX) break;
            cur = gap_end + 1;
        }
    }
    if (rec.len == 0) die("no System RAM record is readable via /proc/kcore or /dev/mem");
    return rec;
}

static uint64_t total_bytes(const range_vec_t *v) {
    uint64_t total = 0;
    for (size_t i = 0; i < v->len; i++) {
        total += v->items[i].end - v->items[i].start + 1;
    }
    return total;
}

static void print_ranges(const range_vec_t *v) {
    putchar('[');
    for (size_t i = 0; i < v->len; i++) {
        if (i) putchar(',');
        printf("[%" PRIu64 ",%" PRIu64 "]", v->items[i].start, v->items[i].end);
    }
    putchar(']');
}

static void print_segments(const segment_vec_t *v) {
    putchar('[');
    for (size_t i = 0; i < v->len; i++) {
        if (i) putchar(',');
        printf("[%" PRIu64 ",%" PRIu64 "]", v->items[i].start, v->items[i].end);
    }
    putchar(']');
}

static int inspect_mode(void) {
    range_vec_t ram = read_system_ram();
    segment_vec_t segs = read_kcore_segments();
    range_vec_t devmem_ranges = {0};
    range_vec_t unreadable = {0};
    range_vec_t rec = build_records(&ram, &segs, &devmem_ranges, &unreadable);
    uint64_t sys_bytes = total_bytes(&ram);
    uint64_t rec_bytes = total_bytes(&rec);
    printf("{\"version\":\"" VERSION "\",\"source\":\"/proc/kcore\",\"system_ram_ranges\":");
    print_ranges(&ram);
    printf(",\"kcore_segments\":");
    print_segments(&segs);
    printf(",\"devmem_ranges\":");
    print_ranges(&devmem_ranges);
    printf(",\"unreadable_ranges\":");
    print_ranges(&unreadable);
    printf(",\"records\":");
    print_ranges(&rec);
    printf(",\"system_ram_bytes\":%" PRIu64 ",\"record_count\":%zu,\"records_bytes\":%" PRIu64
           ",\"headers_bytes\":%zu,\"expected_size\":%" PRIu64 ",\"full_zero_possible\":%s}\n",
           sys_bytes, rec.len, rec_bytes, rec.len * 32, rec_bytes + rec.len * 32,
           unreadable.len == 0 ? "true" : "false");
    free(ram.items);
    free(segs.items);
    free(devmem_ranges.items);
    free(unreadable.items);
    free(rec.items);
    return 0;
}

static const segment_t *find_segment(const segment_vec_t *segs, uint64_t addr) {
    for (size_t i = 0; i < segs->len; i++) {
        if (segs->items[i].start <= addr && addr <= segs->items[i].end) return &segs->items[i];
    }
    return NULL;
}

static int acquire_mode(const char *out_path) {
    range_vec_t ram = read_system_ram();
    segment_vec_t segs = read_kcore_segments();
    range_vec_t devmem_ranges = {0};
    range_vec_t unreadable = {0};
    range_vec_t rec = build_records(&ram, &segs, &devmem_ranges, &unreadable);
    if (unreadable.len > 0) {
        fprintf(stderr, "twin-memcap: full-zero acquisition failed closed: System RAM range(s) not readable via /proc/kcore or /dev/mem: ");
        for (size_t i = 0; i < unreadable.len; i++) {
            fprintf(stderr, "%s0x%" PRIx64 "-0x%" PRIx64, i ? "," : "",
                    unreadable.items[i].start, unreadable.items[i].end);
        }
        fputc('\n', stderr);
        exit(1);
    }
    int kfd = open("/proc/kcore", O_RDONLY);
    if (kfd < 0) die_errno("cannot open /proc/kcore");
    int dfd = open("/dev/mem", O_RDONLY);
    int ofd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (ofd < 0) die_errno("cannot create output file");
    unsigned char *buf = malloc(IO_CHUNK);
    if (!buf) die("out of memory");
    uint64_t bytes_emitted = 0;
    for (size_t i = 0; i < rec.len; i++) {
        uint64_t s = rec.items[i].start, e = rec.items[i].end;
        const segment_t *sg = find_segment_covering(&segs, s, e);
        unsigned char hdr[32];
        memset(hdr, 0, sizeof(hdr));
        uint32_t magic = LIME_MAGIC, ver = LIME_VERSION;
        memcpy(hdr + 0, &magic, 4);
        memcpy(hdr + 4, &ver, 4);
        memcpy(hdr + 8, &s, 8);
        uint64_t end_incl = e;
        memcpy(hdr + 16, &end_incl, 8);
        uint64_t reserved = 0;
        memcpy(hdr + 24, &reserved, 8);
        if (write(ofd, hdr, 32) != 32) die_errno("write LiME header");
        uint64_t pos = s;
        while (pos <= e) {
            uint64_t remain = e - pos + 1;
            size_t want = remain < IO_CHUNK ? (size_t)remain : IO_CHUNK;
            ssize_t got;
            if (sg) {
                uint64_t file_off = sg->offset + (pos - sg->start);
                got = pread(kfd, buf, want, (off_t)file_off);
                if (got < 0) die_errno("pread /proc/kcore");
            } else {
                if (dfd < 0) die_errno("cannot open /dev/mem for System RAM gap");
                got = pread(dfd, buf, want, (off_t)pos);
                if (got < 0) die_errno("pread /dev/mem");
            }
            if (got == 0) die("unexpected EOF reading memory source");
            if (write(ofd, buf, (size_t)got) != got) die_errno("write memory payload");
            pos += (uint64_t)got;
            bytes_emitted += (uint64_t)got;
            if (pos > e + 1) die("pread returned past record end");
        }
    }
    if (fsync(ofd) != 0) die_errno("fsync output");
    close(ofd);
    close(kfd);
    if (dfd >= 0) close(dfd);
    uint64_t headers = rec.len * 32;
    uint64_t expected = total_bytes(&rec);
    if (bytes_emitted != expected) die("internal error: bytes emitted != sum(records)");
    if (expected != total_bytes(&ram)) die("internal error: records != System RAM bytes");
    printf("{\"version\":\"" VERSION "\",\"source\":\"/proc/kcore\",\"record_count\":%zu,"
           "\"bytes_emitted\":%" PRIu64 ",\"headers_bytes\":%" PRIu64 ",\"total_bytes\":%" PRIu64 ","
           "\"records\":",
           rec.len, bytes_emitted, headers, bytes_emitted + headers);
    print_ranges(&rec);
    printf("}\n");
    free(buf);
    free(ram.items);
    free(segs.items);
    free(devmem_ranges.items);
    free(unreadable.items);
    free(rec.items);
    return 0;
}

static uint64_t parse_addr(const char *s) {
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno || !end || *end != '\0') die("invalid address argument");
    return (uint64_t)v;
}

static int check_zero_mode(int argc, char **argv) {
    if (argc < 2 || (argc % 2) != 0) die("check-zero needs <start> <end> pairs");
    segment_vec_t segs = read_kcore_segments();
    int kfd = open("/proc/kcore", O_RDONLY);
    if (kfd < 0) die_errno("cannot open /proc/kcore");
    int dfd = -1;
    unsigned char *buf = malloc(IO_CHUNK);
    if (!buf) die("out of memory");
    uint64_t total = 0;
    for (int i = 0; i < argc; i += 2) {
        uint64_t s = parse_addr(argv[i]);
        uint64_t e = parse_addr(argv[i + 1]);
        if (s > e) die("check-zero range start > end");
        uint64_t pos = s;
        while (pos <= e) {
            const segment_t *sg = find_segment(&segs, pos);
            uint64_t seg_end = e;
            int use_devmem = 0;
            if (sg) {
                if (sg->end < seg_end) seg_end = sg->end;
            } else {
                use_devmem = 1;
                if (dfd < 0) dfd = open("/dev/mem", O_RDONLY);
                if (dfd < 0) die_errno("cannot open /dev/mem for omitted System RAM range");
            }
            uint64_t remain = seg_end - pos + 1;
            size_t want = remain < IO_CHUNK ? (size_t)remain : IO_CHUNK;
            ssize_t got;
            if (use_devmem) {
                got = pread(dfd, buf, want, (off_t)pos);
                if (got < 0) die_errno("pread /dev/mem in check-zero");
            } else {
                uint64_t file_off = sg->offset + (pos - sg->start);
                got = pread(kfd, buf, want, (off_t)file_off);
                if (got < 0) die_errno("pread /proc/kcore in check-zero");
            }
            if (got == 0) die("unexpected EOF in check-zero");
            for (ssize_t k = 0; k < got; k++) {
                if (buf[k] != 0) {
                    printf("NONZERO=1 start=%" PRIu64 " end=%" PRIu64 " first=0x%" PRIx64 "\n",
                           s, e, pos + (uint64_t)k);
                    free(buf);
                    free(segs.items);
                    close(kfd);
                    if (dfd >= 0) close(dfd);
                    return 3;
                }
            }
            pos += (uint64_t)got;
            total += (uint64_t)got;
            if (pos > seg_end + 1) die("pread returned past range end");
        }
    }
    printf("ZERO=1 ranges=%d bytes=%" PRIu64 "\n", argc / 2, total);
    free(buf);
    free(segs.items);
    close(kfd);
    if (dfd >= 0) close(dfd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0)) {
        printf("twin-memcap " VERSION "\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "inspect") == 0) return inspect_mode();
    if (argc >= 3 && strcmp(argv[1], "acquire") == 0) return acquire_mode(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "check-zero") == 0) return check_zero_mode(argc - 2, argv + 2);
    fprintf(stderr,
            "usage: twin-memcap [--version | inspect | acquire <out.lime> | check-zero <start> <end> ...]\n");
    return 2;
}
