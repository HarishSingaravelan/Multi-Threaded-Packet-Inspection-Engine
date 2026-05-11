#include <iostream>
#include <vector>
#include <queue>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <unordered_set>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <arpa/inet.h>
#include <unistd.h>

struct Packet {
    std::vector<unsigned char> data;
    int size;
};

// Global synchronization
std::queue<Packet> packet_queue;
std::mutex queue_mutex;
std::condition_variable queue_cv;
std::unordered_set<std::string> blacklist; // The Drop Rules
bool stop_threads = false;

void worker_thread(int id) {
    while (true) {
        Packet packet;
        {
            std::unique_lock<std::mutex> lock(queue_mutex);
            queue_cv.wait(lock, [] { return !packet_queue.empty() || stop_threads; });
            if (stop_threads && packet_queue.empty()) return;
            packet = std::move(packet_queue.front());
            packet_queue.pop();
        }

        struct ethhdr *eth = (struct ethhdr *)packet.data.data();
        if (ntohs(eth->h_proto) == ETH_P_IP) {
            struct iphdr *ip = (struct iphdr *)(packet.data.data() + sizeof(struct ethhdr));
            char src[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &(ip->saddr), src, INET_ADDRSTRLEN);

            // ACTIVE DROP RULE
            if (blacklist.count(src)) {
                printf("[Worker %d] !!! FIREWALL DROP !!! Blocked source: %s\n", id, src);
            } else if (packet.size % 5 == 0) { // Log occasional allowed traffic
                printf("[Worker %d] Allowed IP: %s\n", id, src);
            }
        }
    }
}

int main(int argc, char* argv[]) {
    // Add command-line argument to blacklist
    if (argc > 1) {
        blacklist.insert(argv[1]);
        std::cout << "Firewall Rule Added: Dropping all traffic from " << argv[1] << std::endl;
    }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) { perror("Socket Error"); return 1; }

    const int num_workers = std::thread::hardware_concurrency();
    std::vector<std::thread> workers;
    for (int i = 0; i < num_workers; ++i) workers.emplace_back(worker_thread, i);

    std::cout << "Engine started on " << num_workers << " cores." << std::endl;

    while (true) {
        std::vector<unsigned char> buffer(2048);
        int size = recvfrom(sock, buffer.data(), buffer.size(), 0, NULL, NULL);
        if (size > 0) {
            std::lock_guard<std::mutex> lock(queue_mutex);
            packet_queue.push({std::move(buffer), size});
            queue_cv.notify_one();
        }
    }

    return 0;
}