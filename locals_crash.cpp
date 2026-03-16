#include <iostream>

struct Payload {
    int id;
    double scale;
};

static void crash_with_locals(int seed) {
    Payload payload{seed, seed * 2.5};
    int mirrored_id = payload.id * 2;
    double mixed_scale = payload.scale + 3.25;
    volatile int summary = mirrored_id + static_cast<int>(mixed_scale);

    std::cout << "[*] locals payload.id=" << payload.id << " summary=" << summary << std::endl;

    int* null_ptr = nullptr;
    *null_ptr = summary;
}

int main() {
    crash_with_locals(7);
    return 0;
}
