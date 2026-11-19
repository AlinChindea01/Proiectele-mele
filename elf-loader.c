// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <sys/auxv.h>
#include <sys/resource.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
    void *elf_contents = map_elf(filename);
    
    Elf64_Ehdr *ehdr = (Elf64_Ehdr*)elf_contents;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0) {
        fprintf(stderr, "Not a valid ELF file\n");
        exit(3);
    }
    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "Not a 64-bit ELF\n");
        exit(4);
    }

    typedef struct {
        void *aligned_addr;
        size_t aligned_memsz;
        Elf64_Word flags;
    } SegmentInfo;

    SegmentInfo segments[ehdr->e_phnum];
    int segment_count = 0;

    int fd = open(filename, O_RDONLY);
    if (fd < 0) {
        perror("open target binary");
        exit(1);
    }

    uintptr_t load_base = 0;
    uintptr_t loaded_phdr_vaddr = 0;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        Elf64_Phdr *phdr = (Elf64_Phdr*)((char*)elf_contents + ehdr->e_phoff + i * ehdr->e_phentsize);
        if (phdr->p_type != PT_LOAD) continue;

        uintptr_t vaddr = phdr->p_vaddr;
        if (ehdr->e_type == ET_DYN) {
            vaddr += load_base;
        }

        uintptr_t page_offset = vaddr & 0xFFF;
        uintptr_t aligned_vaddr = vaddr - page_offset;
        size_t aligned_memsz = phdr->p_memsz + page_offset;
        off_t aligned_offset = phdr->p_offset - page_offset;

        int flags = MAP_PRIVATE;
        if (ehdr->e_type == ET_EXEC || (ehdr->e_type == ET_DYN && load_base != 0)) {
            flags |= MAP_FIXED_NOREPLACE;
        }

        void *mapped = mmap((void*)aligned_vaddr, aligned_memsz, 
                            PROT_READ | PROT_WRITE, 
                            flags, fd, aligned_offset);

        if (mapped == MAP_FAILED) {
            perror("mmap segment failed");
            exit(5);
        }

        if (ehdr->e_type == ET_DYN && load_base == 0) {
            load_base = (uintptr_t)mapped - phdr->p_vaddr;
        }

        if (phdr->p_memsz > phdr->p_filesz) {
            uintptr_t bss_start = load_base + phdr->p_vaddr + phdr->p_filesz;
            size_t bss_size = phdr->p_memsz - phdr->p_filesz;
            memset((void*)bss_start, 0, bss_size);
        }

        segments[segment_count].aligned_addr = (void*)aligned_vaddr;
        segments[segment_count].aligned_memsz = aligned_memsz;
        segments[segment_count].flags = phdr->p_flags;
        segment_count++;

        if (phdr->p_offset <= ehdr->e_phoff && 
            (ehdr->e_phoff + ehdr->e_phnum * ehdr->e_phentsize) <= (phdr->p_offset + phdr->p_filesz)) {
            loaded_phdr_vaddr = load_base + phdr->p_vaddr + (ehdr->e_phoff - phdr->p_offset);
        }
    }

    close(fd);

    for (int i = 0; i < segment_count; i++) {
        int prot = 0;
        if (segments[i].flags & PF_R) prot |= PROT_READ;
        if (segments[i].flags & PF_W) prot |= PROT_WRITE;
        if (segments[i].flags & PF_X) prot |= PROT_EXEC;

        if (mprotect(segments[i].aligned_addr, segments[i].aligned_memsz, prot) < 0) {
            perror("mprotect failed");
            exit(6);
        }
    }

    struct rlimit limit;
    getrlimit(RLIMIT_STACK, &limit);
    size_t stack_size = (limit.rlim_cur == RLIM_INFINITY) ? (8 * 1024 * 1024) : limit.rlim_cur;

    void *stack_mem = mmap(NULL, stack_size, PROT_READ | PROT_WRITE, 
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0);
    if (stack_mem == MAP_FAILED) {
        perror("mmap stack failed");
        exit(7);
    }

    char *sp_char = (char *)stack_mem + stack_size;

    int envc = 0;
    while (envp[envc] != NULL) envc++;

    uintptr_t envp_addrs[envc];
    for (int i = envc - 1; i >= 0; i--) {
        size_t len = strlen(envp[i]) + 1;
        sp_char -= len;
        memcpy(sp_char, envp[i], len);
        envp_addrs[i] = (uintptr_t)sp_char;
    }

    uintptr_t argv_addrs[argc];
    for (int i = argc - 1; i >= 0; i--) {
        size_t len = strlen(argv[i]) + 1;
        sp_char -= len;
        memcpy(sp_char, argv[i], len);
        argv_addrs[i] = (uintptr_t)sp_char;
    }

    unsigned long *sp = (unsigned long *)((uintptr_t)sp_char & ~0xFUL);

    size_t auxv_count = 11; // Număr de perechi în vectorul Aux
    size_t total_words = 1 + (argc + 1) + (envc + 1) + (auxv_count * 2);
    if (total_words % 2 != 0) {
        sp--;
    }

    static uint64_t random_bytes[2] = {0x1234567890ABCDEF, 0xFEDCBA0987654321};

    if (loaded_phdr_vaddr == 0) {
        loaded_phdr_vaddr = (uintptr_t)((char*)elf_contents + ehdr->e_phoff);
    }

    *(--sp) = 0;                                       *(--sp) = AT_NULL;
    *(--sp) = (uintptr_t)(load_base + ehdr->e_entry);  *(--sp) = AT_ENTRY;
    *(--sp) = ehdr->e_phnum;                          *(--sp) = AT_PHNUM;
    *(--sp) = ehdr->e_phentsize;                      *(--sp) = AT_PHENT;
    *(--sp) = loaded_phdr_vaddr;                      *(--sp) = AT_PHDR;
    *(--sp) = 4096;                                   *(--sp) = AT_PAGESZ;
    *(--sp) = (uintptr_t)random_bytes;                *(--sp) = AT_RANDOM;
    *(--sp) = getuid();                               *(--sp) = AT_UID;
    *(--sp) = geteuid();                              *(--sp) = AT_EUID;
    *(--sp) = getgid();                               *(--sp) = AT_GID;
    *(--sp) = getegid();                              *(--sp) = AT_EGID;

    *(--sp) = 0;
    for (int i = envc - 1; i >= 0; i--) {
        *(--sp) = envp_addrs[i];
    }

    *(--sp) = 0;
    for (int i = argc - 1; i >= 0; i--) {
        *(--sp) = argv_addrs[i];
    }

    *(--sp) = argc;

    void (*entry)() = (void (*)())(load_base + ehdr->e_entry);

    __asm__ __volatile__(
            "mov %0, %%rsp\n"
            "xor %%rbp, %%rbp\n"
            "jmp *%1\n"
            :
            : "r"(sp), "r"(entry)
            : "memory"
            );
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
