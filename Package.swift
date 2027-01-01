// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "osx-secret-vault-mcp",
    platforms: [
        .macOS(.v15),
    ],
    products: [
        .library(name: "VaultDomain", targets: ["VaultDomain"]),
        .library(name: "VaultCore", targets: ["VaultCore"]),
        .executable(name: "VaultCoreProbe", targets: ["VaultCoreProbe"]),
    ],
    targets: [
        .target(
            name: "VaultDomain"
        ),
        .target(
            name: "VaultCore",
            dependencies: ["VaultDomain"]
        ),
        .executableTarget(
            name: "VaultCoreProbe",
            dependencies: ["VaultDomain", "VaultCore"]
        ),
        .testTarget(
            name: "VaultDomainTests",
            dependencies: ["VaultDomain"]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultDomain", "VaultCore"]
        ),
    ]
)
