// swift-tools-version: 5.9
import PackageDescription

#if os(macOS)
let products: [Product] = [
    .executable(name: "Duetoo", targets: ["Duetoo"])
]
var targets: [Target] = [
    .target(
        name: "DuetooCore",
        path: "Sources/DuetooCore"
    ),
    .target(
        name: "DuetooCrypto",
        dependencies: ["DuetooCore"],
        path: "Sources/DuetooCrypto"
    ),
    .executableTarget(
        name: "Duetoo",
        dependencies: ["DuetooCore", "DuetooCrypto"],
        path: "Sources/Duetoo",
        resources: [
            .process("Resources")
        ]
    ),
    .testTarget(
        name: "DuetooCoreTests",
        dependencies: ["DuetooCore", "DuetooCrypto"],
        path: "Tests/DuetooCoreTests"
    ),
    .testTarget(
        name: "DuetooBrandTests",
        dependencies: [],
        path: "Tests/DuetooBrandTests"
    ),
]
#else
// Linux: DuetooCore + brand packaging tests only (no AppKit / CryptoKit).
let products: [Product] = []
var targets: [Target] = [
    .target(
        name: "DuetooCore",
        path: "Sources/DuetooCore"
    ),
    .testTarget(
        name: "DuetooCoreTests",
        dependencies: ["DuetooCore"],
        path: "Tests/DuetooCoreTests"
    ),
    .testTarget(
        name: "DuetooBrandTests",
        dependencies: [],
        path: "Tests/DuetooBrandTests"
    ),
]
#endif

let package = Package(
    name: "Duetoo",
    platforms: [
        .macOS(.v14)
    ],
    products: products,
    dependencies: [],
    targets: targets
)
