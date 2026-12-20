// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "Sidehatch",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "SidehatchCore", targets: ["SidehatchCore"]),
        .executable(name: "sidehatch", targets: ["SidehatchCLI"]),
        .executable(name: "SidehatchApp", targets: ["SidehatchApp"]),
        .executable(name: "sidehatch-tests", targets: ["SidehatchTests"])
    ],
    targets: [
        .target(
            name: "SidehatchCore",
            path: "Sources/SidehatchCore",
            linkerSettings: [
                .linkedFramework("IOKit")
            ]
        ),
        .executableTarget(
            name: "SidehatchCLI",
            dependencies: ["SidehatchCore"],
            path: "Sources/SidehatchCLI"
        ),
        .executableTarget(
            name: "SidehatchApp",
            dependencies: ["SidehatchCore"],
            path: "Sources/SidehatchApp"
        ),
        .executableTarget(
            name: "SidehatchTests",
            dependencies: ["SidehatchCore"],
            path: "Sources/SidehatchTests"
        )
    ]
)
