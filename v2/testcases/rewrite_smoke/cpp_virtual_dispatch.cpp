/* Virtual calls through base-class pointers to stack objects.
 * Lift target: cpp_virtual_dispatch — vtable loads and indirect CALLs.
 * Goal: the input selects which derived object each call reaches, so the
 * call target comes from a vptr stored at runtime, then a .rdata vtable.
 */
#include <cstdio>

struct Shape {
    virtual ~Shape() = default;
    virtual int area() const = 0;
    virtual int sides() const { return 0; }
};

struct Square : Shape {
    explicit Square(int s) : side(s) {}
    int area() const override { return side * side; }
    int sides() const override { return 4; }
    int side;
};

struct Rect : Shape {
    Rect(int w, int h) : width(w), height(h) {}
    int area() const override { return width * height; }
    int sides() const override { return 4 + (width != height); }
    int width;
    int height;
};

struct Triangle : Shape {
    Triangle(int b, int h) : base(b), height(h) {}
    int area() const override { return base * height / 2; }
    int sides() const override { return 3; }
    int base;
    int height;
};

__declspec(noinline)
int cpp_virtual_dispatch(int n) {
    Square square(n);
    Rect rect(n, n + 3);
    Triangle triangle(n + 1, 2 * n);
    const Shape* shapes[3] = {&square, &rect, &triangle};

    int total = 0;
    for (int i = 0; i < 6; ++i) {
        const Shape* shape = shapes[(n + i) % 3];
        total += shape->area() * shape->sides() - i;
    }
    return total;
}

int main() {
    std::printf("virtual(5)=%d virtual(10)=%d\n", cpp_virtual_dispatch(5), cpp_virtual_dispatch(10));
    return 0;
}
