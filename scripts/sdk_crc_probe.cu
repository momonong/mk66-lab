// 在已知 EVB 範例上比較三種資料範圍與六個標準 CRC16；只從標準輸入讀檔。
#include <cuda_runtime.h>
#include <array>
#include <cstdint>
#include <cstdio>
#include <iostream>

constexpr int sample_bytes = 65140;
constexpr int mp_size = 512;
constexpr int auth_size = 304;
constexpr int header_size = 1024;
constexpr int crc_offset = mp_size + auth_size;
constexpr int payload_offset = mp_size + header_size;

struct Model {
    uint16_t polynomial;
    uint16_t initial;
    uint16_t final_xor;
    bool reflected;
};

__global__ void compare_ranges(const uint8_t* sample, uint16_t* result) {
    constexpr Model models[] = {
        {0xa001, 0x0000, 0, true}, {0xa001, 0xffff, 0, true},
        {0x1021, 0x0000, 0, false}, {0x1021, 0xffff, 0, false},
        {0x8408, 0x0000, 0, true}, {0x8408, 0xffff, 0xffff, true}
    };
    int range = blockIdx.x;
    Model model = models[threadIdx.x];
    const uint8_t* bytes = sample;
    int starts[] = {0, payload_offset, crc_offset + 2, crc_offset + 2};
    int ends[] = {9, sample_bytes, sample_bytes, payload_offset};
    if (range == 0) bytes = reinterpret_cast<const uint8_t*>("123456789");
    uint16_t crc = model.initial;
    for (int i = starts[range]; i < ends[range]; ++i) {
        crc ^= model.reflected ? bytes[i] : (uint16_t(bytes[i]) << 8);
        for (int bit = 0; bit < 8; ++bit) {
            if (model.reflected) {
                crc = (crc >> 1) ^ ((crc & 1) ? model.polynomial : 0);
            } else {
                crc = (crc << 1) ^ ((crc & 0x8000) ? model.polynomial : 0);
            }
        }
    }
    result[range * 6 + threadIdx.x] = crc ^ model.final_xor;
}

void checked(cudaError_t err) {
    if (err != cudaSuccess) throw err;
}

template <typename T>
class DeviceBuffer {
public:
    explicit DeviceBuffer(size_t count) { checked(cudaMalloc(&data, count * sizeof(T))); }
    ~DeviceBuffer() { cudaFree(data); }
    DeviceBuffer(const DeviceBuffer&) = delete;
    DeviceBuffer& operator=(const DeviceBuffer&) = delete;
    T* data = nullptr;
};

// 由上層以 nvidia-smi 保留 context 空間。建立 context 後再確定兩個緩衝區放得下。
void compute(const std::array<uint8_t, sample_bytes>& input, std::array<uint16_t, 24>& result) {
    size_t available, total;
    checked(cudaMemGetInfo(&available, &total));
    if (available < input.size() + sizeof(result)) throw cudaErrorMemoryAllocation;
    DeviceBuffer<uint8_t> sample(input.size());
    DeviceBuffer<uint16_t> device_result(result.size());
    checked(cudaMemcpy(sample.data, input.data(), input.size(), cudaMemcpyHostToDevice));
    compare_ranges<<<4, 6>>>(sample.data, device_result.data);
    checked(cudaGetLastError());
    checked(cudaMemcpy(result.data(), device_result.data, sizeof(result), cudaMemcpyDeviceToHost));
}

int main() {
    std::array<uint8_t, sample_bytes> input{};
    if (!std::cin.read(reinterpret_cast<char*>(input.data()), input.size()) ||
        std::cin.peek() != EOF || input[crc_offset + 2] != 0x0b) {
        std::fprintf(stderr, "輸入與固定的 BB2 EVB 範例長度或 IC 欄位不符\n");
        return 2;
    }
    cudaDeviceProp device{};
    std::array<uint16_t, 24> result{};
    try {
        checked(cudaGetDeviceProperties(&device, 0));
        compute(input, result);
    } catch (cudaError_t err) {
        std::fprintf(stderr, "CUDA 檢查失敗：%s\n", cudaGetErrorString(err));
        if (err == cudaErrorMemoryAllocation || err == cudaErrorDevicesUnavailable ||
            err == cudaErrorNoDevice) return 75;
        return 2;
    }
    const uint16_t check[] = {0xbb3d,0x4b37,0x31c3,0x29b1,0x2189,0x906e};
    const char* names[] = {"ARC","MODBUS","XMODEM","IBM-3740","KERMIT","IBM-SDLC"};
    const char* ranges[] = {"123456789","payload","CRC16 欄位之後至檔尾","CRC16 欄位之後至 header 結尾"};
    for (int i = 0; i < 6; ++i) {
        if (result[i] != check[i]) {
            std::fprintf(stderr, "%s 的標準檢查向量不符\n", names[i]);
            return 2;
        }
    }
    const unsigned saved = input[crc_offset] | (unsigned(input[crc_offset+1]) << 8);
    std::printf("{\"GPU\":\"%s\",\"樣本位元組\":%d,\"儲存CRC16\":\"%04x\",\"結果\":[", device.name, sample_bytes, saved);
    for (int row = 0; row < 4; ++row) {
        for (int col = 0; col < 6; ++col) {
            std::printf("%s{\"範圍\":\"%s\",\"模型\":\"%s\",\"CRC16\":\"%04x\"}",
                        row || col ? "," : "", ranges[row], names[col], unsigned(result[row*6+col]));
        }
    }
    std::puts("]}");
}
