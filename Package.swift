// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "sc-agent",
    platforms: [.macOS(.v13)],
    targets: [
        .target(name: "SCAgentCore"),
        .executableTarget(name: "sc-agent", dependencies: ["SCAgentCore"]),
        .testTarget(name: "SCAgentCoreTests", dependencies: ["SCAgentCore"]),
    ]
)
