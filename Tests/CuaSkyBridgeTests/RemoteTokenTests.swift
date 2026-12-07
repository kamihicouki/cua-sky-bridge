import Foundation
import Testing
@testable import CuaSkyBridgeCore

@Suite("RemoteToken パック検証")
struct RemoteTokenTests {
    @Test("20バイトのAX RemoteTokenバイナリレイアウトが正しい")
    func remoteTokenLayout() {
        let pid: Int32 = 12345
        let elementID: UInt64 = 0x0102_0304_0506_0708
        let token = SkyLightBridge.makeRemoteToken(pid: pid, elementID: elementID)

        #expect(token.count == 20)

        let decodedPid = token.withUnsafeBytes { buf in
            Int32(littleEndian: buf.loadUnaligned(fromByteOffset: 0, as: Int32.self))
        }
        let decodedZero = token.withUnsafeBytes { buf in
            Int32(littleEndian: buf.loadUnaligned(fromByteOffset: 4, as: Int32.self))
        }
        let decodedMagic = token.withUnsafeBytes { buf in
            Int32(littleEndian: buf.loadUnaligned(fromByteOffset: 8, as: Int32.self))
        }
        let decodedElemID = token.withUnsafeBytes { buf in
            UInt64(littleEndian: buf.loadUnaligned(fromByteOffset: 12, as: UInt64.self))
        }

        #expect(decodedPid == pid)
        #expect(decodedZero == 0)
        #expect(decodedMagic == 0x636f636f)
        #expect(decodedElemID == elementID)
    }
}
