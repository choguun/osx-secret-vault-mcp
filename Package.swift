// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "osx-secret-vault-mcp",
    platforms: [
        .macOS(.v15),
    ],
    products: [
        .library(name: "VaultDomain", targets: ["VaultDomain"]),
    ],
    targets: [
        .target(
            name: "VaultDomain"
        ),
        .testTarget(
            name: "VaultDomainTests",
            dependencies: ["VaultDomain"]
        ),
    ]
)
