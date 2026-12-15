// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "AudrenQuickstartExample",
    platforms: [.macOS(.v13)],
    dependencies: [
        .package(path: "../../../audren/packages/swift"),
    ],
    targets: [
        .executableTarget(
            name: "AudrenQuickstart",
            dependencies: [.product(name: "AudrenSDK", package: "swift")],
            path: "Sources/AudrenQuickstart"
        ),
    ]
)
