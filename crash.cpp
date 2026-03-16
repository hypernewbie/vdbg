#include <iostream>
#include <string>
#include <vector>

struct Data {
    int id;
    float value;
};

void deep_crash(Data* data, int depth) {
    if (depth > 5) {
        std::cout << "--- TRACE: Reached depth 5, about to deref null ---" << std::endl;
        Data* null_ptr = nullptr;
        std::cout << "Crashing now with id: " << null_ptr->id << std::endl;
    }
    data->id = depth;
    data->value = static_cast<float>(depth) * 1.5f;
    deep_crash(data, depth + 1);
}

int main(int argc, char** argv) {
    bool spicey = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--extra-spicey") {
            spicey = true;
        }
    }

    if (spicey) {
        std::cout << "[!] EXTRA SPICEY CRASH MODE ACTIVATED" << std::endl;
        Data my_data = {42, 99.9f};
        deep_crash(&my_data, 0);
    } else {
        std::cout << "[*] Normal crash mode." << std::endl;
        int* p = nullptr;
        *p = 123;
    }
    
    return 0;
}
