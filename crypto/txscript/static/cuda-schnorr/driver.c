/* CUDA Driver API bindings for the operations used here. All entry points are
 * resolved at runtime. A device and its context belong to one Rust worker thread. */
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef void *Handle;
typedef uintptr_t DevicePtr;
typedef int Status;

typedef struct {
    void *library;
    Status (*cuInit)(unsigned);
    Status (*cuDeviceGetCount)(int *);
    Status (*cuDeviceGet)(int *, int);
    Status (*cuDeviceGetName)(char *, int, int);
    Status (*cuDevicePrimaryCtxRetain)(Handle *, int);
    Status (*cuDevicePrimaryCtxRelease_v2)(int);
    Status (*cuCtxPushCurrent_v2)(Handle);
    Status (*cuCtxPopCurrent_v2)(Handle *);
    Status (*cuModuleLoadData)(Handle *, const void *);
    Status (*cuModuleGetFunction)(Handle *, Handle, const char *);
    Status (*cuModuleUnload)(Handle);
    Status (*cuStreamCreate)(Handle *, unsigned);
    Status (*cuStreamSynchronize)(Handle);
    Status (*cuStreamDestroy_v2)(Handle);
    Status (*cuMemAlloc_v2)(DevicePtr *, size_t);
    Status (*cuMemFree_v2)(DevicePtr);
    Status (*cuMemAllocHost_v2)(void **, size_t);
    Status (*cuMemFreeHost)(void *);
    Status (*cuMemcpyHtoDAsync_v2)(DevicePtr, const void *, size_t, Handle);
    Status (*cuMemcpyDtoHAsync_v2)(void *, DevicePtr, size_t, Handle);
    Status (*cuLaunchKernel)(Handle, unsigned, unsigned, unsigned, unsigned, unsigned,
                             unsigned, unsigned, Handle, void **, void **);

    int device, pushed;
    unsigned capacity;
    Handle context, module, kernel, stream;
    DevicePtr records, results;
    void *host_records, *host_results;
} Device;

static void release_context(Device *d) {
    if (d->pushed) {
        if (d->stream) d->cuStreamSynchronize(d->stream);
        if (d->host_results) d->cuMemFreeHost(d->host_results);
        if (d->host_records) d->cuMemFreeHost(d->host_records);
        if (d->results) d->cuMemFree_v2(d->results);
        if (d->records) d->cuMemFree_v2(d->records);
        if (d->stream) d->cuStreamDestroy_v2(d->stream);
        if (d->module) d->cuModuleUnload(d->module);
        Handle saved;
        d->cuCtxPopCurrent_v2(&saved);
    }
    if (d->context) d->cuDevicePrimaryCtxRelease_v2(d->device);
    d->pushed = 0;
    d->records = d->results = 0;
    d->host_records = d->host_results = NULL;
    d->context = d->module = d->kernel = d->stream = NULL;
}

void kaspa_cuda_schnorr_close(Device *d) {
    release_context(d);
    if (d->library) dlclose(d->library);
    free(d);
}

static int select_device(Device *d, int ordinal, const char *ptx, const char **reason) {
#define TRY(expr) do { if ((expr) != 0) { *reason = #expr; return 0; } } while (0)
    TRY(d->cuDeviceGet(&d->device, ordinal));
    TRY(d->cuDevicePrimaryCtxRetain(&d->context, d->device));
    TRY(d->cuCtxPushCurrent_v2(d->context));
    d->pushed = 1;
    TRY(d->cuModuleLoadData(&d->module, ptx));
    TRY(d->cuModuleGetFunction(&d->kernel, d->module, "verify"));
    TRY(d->cuStreamCreate(&d->stream, 1)); /* CU_STREAM_NON_BLOCKING */
    TRY(d->cuMemAlloc_v2(&d->records, d->capacity * (size_t)128));
    TRY(d->cuMemAlloc_v2(&d->results, d->capacity));
    TRY(d->cuMemAllocHost_v2(&d->host_records, d->capacity * (size_t)128));
    TRY(d->cuMemAllocHost_v2(&d->host_results, d->capacity));
    return 1;
#undef TRY
}

Device *kaspa_cuda_schnorr_open(const char *ptx, unsigned capacity, const char **reason) {
    Device *d = calloc(1, sizeof(*d));
    if (!d) { *reason = "allocating driver state"; return NULL; }
    d->capacity = capacity;
    d->library = dlopen("libcuda.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!d->library) { *reason = "loading libcuda.so.1"; goto failed; }
#define LOAD(fn) do { d->fn = dlsym(d->library, #fn); if (!d->fn) { *reason = #fn; goto failed; } } while (0)
    LOAD(cuInit);
    LOAD(cuDeviceGetCount);
    LOAD(cuDeviceGet);
    LOAD(cuDeviceGetName);
    LOAD(cuDevicePrimaryCtxRetain);
    LOAD(cuDevicePrimaryCtxRelease_v2);
    LOAD(cuCtxPushCurrent_v2);
    LOAD(cuCtxPopCurrent_v2);
    LOAD(cuModuleLoadData);
    LOAD(cuModuleGetFunction);
    LOAD(cuModuleUnload);
    LOAD(cuStreamCreate);
    LOAD(cuStreamSynchronize);
    LOAD(cuStreamDestroy_v2);
    LOAD(cuMemAlloc_v2);
    LOAD(cuMemFree_v2);
    LOAD(cuMemAllocHost_v2);
    LOAD(cuMemFreeHost);
    LOAD(cuMemcpyHtoDAsync_v2);
    LOAD(cuMemcpyDtoHAsync_v2);
    LOAD(cuLaunchKernel);
#undef LOAD
    int count;
    if (d->cuInit(0) || d->cuDeviceGetCount(&count) || !count) {
        *reason = "initializing CUDA devices";
        goto failed;
    }
    for (int ordinal = 0; ordinal < count; ordinal++) {
        if (select_device(d, ordinal, ptx, reason)) return d;
        release_context(d);
    }
failed:
    kaspa_cuda_schnorr_close(d);
    return NULL;
}

int kaspa_cuda_schnorr_verify(Device *d, const unsigned char *records, unsigned char *results, unsigned count) {
    if (!count || count > d->capacity) return 0;
    void *args[] = {&d->records, &d->results, &count};
    size_t input_bytes = (size_t)count * 128;
    memcpy(d->host_records, records, input_bytes);
    if (d->cuMemcpyHtoDAsync_v2(d->records, d->host_records, input_bytes, d->stream)) return 0;
    if (d->cuLaunchKernel(d->kernel, (count + 63) / 64, 1, 1, 64, 1, 1, 0, d->stream, args, NULL)) return 0;
    if (d->cuMemcpyDtoHAsync_v2(d->host_results, d->results, count, d->stream)) return 0;
    if (d->cuStreamSynchronize(d->stream)) return 0;
    memcpy(results, d->host_results, count);
    return 1;
}


void kaspa_cuda_schnorr_name(Device *d, char *output, int len) {
    if (d->cuDeviceGetName(output, len, d->device) != 0) output[0] = 0;
    output[len - 1] = 0;
}
