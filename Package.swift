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
        .library(name: "VaultMCP", targets: ["VaultMCP"]),
        .executable(name: "VaultCoreProbe", targets: ["VaultCoreProbe"]),
        .executable(name: "secret-vault-mcp", targets: ["SecretVaultBridge"]),
        .executable(name: "VaultMCPHostCLI", targets: ["VaultMCPHostCLI"]),
        .executable(name: "SecretVault", targets: ["SecretVaultApp"]),
    ],
    targets: [
        .target(
            name: "VaultDomain"
        ),
        .target(
            name: "VaultCore",
            dependencies: ["VaultDomain"]
        ),
        .target(
            name: "VaultMCP",
            dependencies: ["VaultDomain", "VaultCore"]
        ),
        .executableTarget(
            name: "VaultCoreProbe",
            dependencies: ["VaultDomain", "VaultCore"]
        ),
        .executableTarget(
            name: "SecretVaultBridge",
            dependencies: []
        ),
        .executableTarget(
            name: "VaultMCPHostCLI",
            dependencies: ["VaultDomain", "VaultCore", "VaultMCP"]
        ),
        .executableTarget(
            name: "SecretVaultApp",
            dependencies: ["VaultDomain", "VaultCore", "VaultMCP"]
        ),
        .testTarget(
            name: "VaultDomainTests",
            dependencies: ["VaultDomain"]
        ),
        .testTarget(
            name: "VaultCoreTests",
            dependencies: ["VaultDomain", "VaultCore"]
        ),
        .testTarget(
            name: "VaultMCPTests",
            dependencies: ["VaultDomain", "VaultCore", "VaultMCP"]
        ),
        .testTarget(
            name: "SecretVaultAppTests",
            dependencies: ["VaultDomain", "VaultCore", "VaultMCP", "SecretVaultApp"]
        ),
    ]
)
