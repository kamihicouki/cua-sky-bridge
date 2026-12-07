import Foundation

/// 型安全な JSON 値表現（Swift 6 Strict Concurrency 準拠の Sendable 型）
public indirect enum JSONValue: Sendable, Equatable {
    case object([String: JSONValue])
    case array([JSONValue])
    case string(String)
    case int(Int64)
    case double(Double)
    case bool(Bool)
    case null

    /// 生の Foundation オブジェクト（JSONSerialization 出力）から変換する
    public static func from(_ any: Any) -> JSONValue {
        switch any {
        case is NSNull:
            return .null
        case let str as String:
            return .string(str)
        case let num as NSNumber:
            // NSNumber は Bool も数値も表現するため CFGetTypeID で厳密に判別する
            if CFGetTypeID(num) == CFBooleanGetTypeID() {
                return .bool(num.boolValue)
            }
            let objCType = String(cString: num.objCType)
            if objCType == "d" || objCType == "f" {
                let d = num.doubleValue
                if d.rounded(.towardZero) == d, abs(d) < Double(Int64.max),
                   let exact = Int64(exactly: d), String(describing: num).contains(".") == false {
                    return .int(exact)
                }
                return .double(d)
            }
            return .int(num.int64Value)
        case let dict as [String: Any]:
            var result: [String: JSONValue] = [:]
            result.reserveCapacity(dict.count)
            for (k, v) in dict {
                result[k] = from(v)
            }
            return .object(result)
        case let arr as [Any]:
            return .array(arr.map { from($0) })
        default:
            return .string(String(describing: any))
        }
    }

    /// JSONSerialization 用の Foundation オブジェクトへ変換する
    public func toAny() -> Any {
        switch self {
        case .null:
            return NSNull()
        case .bool(let b):
            return NSNumber(value: b)
        case .int(let i):
            return NSNumber(value: i)
        case .double(let d):
            return NSNumber(value: d)
        case .string(let s):
            return s
        case .array(let arr):
            return arr.map { $0.toAny() }
        case .object(let dict):
            var result: [String: Any] = [:]
            result.reserveCapacity(dict.count)
            for (k, v) in dict {
                result[k] = v.toAny()
            }
            return result
        }
    }

    /// JSON Data からデコードする
    public static func parse(data: Data) throws -> JSONValue {
        let obj = try JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
        return from(obj)
    }

    /// UTF-8 JSON 文字列からデコードする
    public static func parse(string: String) throws -> JSONValue {
        guard let data = string.data(using: .utf8) else {
            throw JSONCodecError.invalidUTF8
        }
        return try parse(data: data)
    }

    /// コンパクトな単一行 JSON Data へエンコードする
    public func serializedData(prettyPrinted: Bool = false) throws -> Data {
        var options: JSONSerialization.WritingOptions = [.withoutEscapingSlashes, .fragmentsAllowed]
        if prettyPrinted {
            options.insert(.prettyPrinted)
        }
        options.insert(.sortedKeys)
        switch self {
        case .object, .array:
            return try JSONSerialization.data(withJSONObject: toAny(), options: options)
        case .string(let s):
            let wrapped = try JSONSerialization.data(withJSONObject: [s], options: options)
            // "[...]" の先頭と末尾の括弧を取り除く
            return wrapped.subdata(in: 1..<(wrapped.count - 1))
        case .int(let i):
            return Data(String(i).utf8)
        case .double(let d):
            return Data(String(d).utf8)
        case .bool(let b):
            return Data((b ? "true" : "false").utf8)
        case .null:
            return Data("null".utf8)
        }
    }

    /// UTF-8 JSON 文字列へエンコードする
    public func serializedString(prettyPrinted: Bool = false) throws -> String {
        let data = try serializedData(prettyPrinted: prettyPrinted)
        guard let str = String(data: data, encoding: .utf8) else {
            throw JSONCodecError.invalidUTF8
        }
        return str
    }

    // MARK: - アクセサヘルパー

    public var objectValue: [String: JSONValue]? {
        if case .object(let o) = self { return o }
        return nil
    }

    public var arrayValue: [JSONValue]? {
        if case .array(let a) = self { return a }
        return nil
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var intValue: Int? {
        switch self {
        case .int(let i): return Int(exactly: i)
        case .double(let d): return Int(exactly: d)
        default: return nil
        }
    }

    public var int64Value: Int64? {
        switch self {
        case .int(let i): return i
        case .double(let d): return Int64(exactly: d)
        default: return nil
        }
    }

    public var doubleValue: Double? {
        switch self {
        case .double(let d): return d
        case .int(let i): return Double(i)
        default: return nil
        }
    }

    public var boolValue: Bool? {
        if case .bool(let b) = self { return b }
        return nil
    }

    public subscript(key: String) -> JSONValue? {
        if case .object(let o) = self { return o[key] }
        return nil
    }
}

public enum JSONCodecError: Error, CustomStringConvertible, Sendable {
    case invalidUTF8
    case invalidJSONRPC(String)

    public var description: String {
        switch self {
        case .invalidUTF8:
            return "UTF-8 変換に失敗しました"
        case .invalidJSONRPC(let reason):
            return "不正な JSON-RPC メッセージ: \(reason)"
        }
    }
}

/// JSON-RPC 2.0 ユーティリティ
public enum JSONRPC {
    public static func response(id: JSONValue, result: JSONValue) -> JSONValue {
        .object([
            "jsonrpc": .string("2.0"),
            "id": id,
            "result": result,
        ])
    }

    public static func error(id: JSONValue, code: Int, message: String, data: JSONValue? = nil) -> JSONValue {
        var err: [String: JSONValue] = [
            "code": .int(Int64(code)),
            "message": .string(message),
        ]
        if let data {
            err["data"] = data
        }
        return .object([
            "jsonrpc": .string("2.0"),
            "id": id,
            "error": .object(err),
        ])
    }

    public static func toolResult(
        text: String,
        structuredContent: JSONValue? = nil,
        isError: Bool = false,
        extraContent: [JSONValue] = []
    ) -> JSONValue {
        var content: [JSONValue] = [
            .object([
                "type": .string("text"),
                "text": .string(text),
            ])
        ]
        content.append(contentsOf: extraContent)
        var obj: [String: JSONValue] = [
            "content": .array(content),
        ]
        if let structuredContent {
            obj["structuredContent"] = structuredContent
        }
        if isError {
            obj["isError"] = .bool(true)
        }
        return .object(obj)
    }
}
