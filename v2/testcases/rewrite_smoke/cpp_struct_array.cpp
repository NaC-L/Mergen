/* std::array of structs filled on the stack and passed by reference.
 * Lift target: cpp_struct_array — address-taken locals, indexed struct fields.
 * Goal: helper functions read and write the caller's stack array through a
 * pointer; a selection sort reorders it with input-dependent swaps.
 */
#include <array>
#include <cstdio>

struct Point {
    int x;
    int y;
};

using Points = std::array<Point, 8>;

__declspec(noinline)
static void fill(Points& points, int seed) {
    for (int i = 0; i < static_cast<int>(points.size()); ++i) {
        points[i].x = (seed * (i + 3)) % 17 - 8;
        points[i].y = (seed + i * 5) % 11 - 5;
    }
}

__declspec(noinline)
static int manhattan(const Point& p) {
    return (p.x < 0 ? -p.x : p.x) + (p.y < 0 ? -p.y : p.y);
}

__declspec(noinline)
static void sort_by_distance(Points& points) {
    for (size_t i = 0; i < points.size(); ++i) {
        size_t best = i;
        for (size_t j = i + 1; j < points.size(); ++j) {
            if (manhattan(points[j]) < manhattan(points[best]))
                best = j;
        }
        const Point tmp = points[i];
        points[i] = points[best];
        points[best] = tmp;
    }
}

__declspec(noinline)
int cpp_struct_array(int seed) {
    Points points{};
    fill(points, seed);
    sort_by_distance(points);
    int checksum = 0;
    for (size_t i = 0; i < points.size(); ++i)
        checksum = checksum * 7 + points[i].x * 3 + points[i].y;
    return checksum;
}

int main() {
    std::printf("struct_array(5)=%d\n", cpp_struct_array(5));
    return 0;
}
