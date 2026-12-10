// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Segue",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(name: "SegueKit", targets: ["SegueKit"]),
        .library(name: "SegueHelperProtocol", targets: ["SegueHelperProtocol"]),
        .library(name: "SegueHelperCore", targets: ["SegueHelperCore"]),
        .executable(name: "Segue", targets: ["Segue"]),
        .executable(name: "segue-core-helper", targets: ["SegueCoreHelper"]),
        .library(name: "SegueReleaseCore", targets: ["SegueReleaseCore"]),
        .executable(name: "segue-release", targets: ["SegueRelease"]),
        .executable(name: "segue-release-ctl", targets: ["SegueReleaseCtl"]),
        .library(name: "SegueInstallerCore", targets: ["SegueInstallerCore"]),
        .executable(name: "segue-installer", targets: ["SegueInstaller"]),
    ],
    targets: [
        .target(name: "SegueHelperProtocol"),
        .target(
            name: "SegueKit",
            dependencies: ["SegueHelperProtocol", "SegueAILayer"]
        ),
        .target(
            name: "SegueHelperCore",
            dependencies: ["SegueHelperProtocol", "SegueAILayer"]
        ),
        .executableTarget(
            name: "Segue",
            dependencies: ["SegueKit"]
        ),
        .executableTarget(
            name: "SegueCoreHelper",
            dependencies: ["SegueHelperCore"]
        ),
        .testTarget(
            name: "SegueKitTests",
            dependencies: ["SegueKit"],
            resources: [
                .copy("Fixtures"),
            ]
        ),
        .testTarget(
            name: "SegueHelperCoreTests",
            dependencies: ["SegueHelperCore", "SegueHelperProtocol", "SegueAILayer"]
        ),
        // AI lock layer (stage 2 groundwork) — pure rendering and answering,
        // no side effects. Own block so concurrent helper work merges cleanly.
        .target(name: "SegueAILayer"),
        .testTarget(
            name: "SegueAILayerTests",
            dependencies: ["SegueAILayer"],
            resources: [
                .copy("Fixtures"),
            ]
        ),
        // Release daemon (design §3) — the escape hatch that restores the
        // network without the helper. Own blocks, nothing above changes.
        .target(
            name: "SegueReleaseCore",
            dependencies: ["SegueHelperProtocol", "SegueAILayer", "SegueHelperCore"]
        ),
        .executableTarget(
            name: "SegueRelease",
            dependencies: ["SegueReleaseCore", "SegueHelperCore"]
        ),
        .executableTarget(
            name: "SegueReleaseCtl",
            dependencies: ["SegueKit", "SegueHelperProtocol"]
        ),
        .testTarget(
            name: "SegueReleaseCoreTests",
            dependencies: [
                "SegueReleaseCore", "SegueHelperProtocol", "SegueAILayer", "SegueHelperCore",
            ]
        ),
        // Privileged installer daemon (design §3) — registered via SMAppService.daemon
        // so macOS verifies the Mach-O binary before anything runs as root.
        .target(
            name: "SegueInstallerCore",
            dependencies: ["SegueHelperProtocol", "SegueHelperCore"]
        ),
        .executableTarget(
            name: "SegueInstaller",
            dependencies: ["SegueInstallerCore", "SegueHelperCore"]
        ),
        .testTarget(
            name: "SegueInstallerCoreTests",
            dependencies: [
                "SegueInstallerCore", "SegueHelperProtocol", "SegueHelperCore",
            ]
        ),
    ]
)
