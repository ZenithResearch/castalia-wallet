import Foundation
import SafariServices

// No native-message permission or custody bridge is exposed by this extension.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let response = NSExtensionItem()
        response.userInfo = [SFExtensionMessageKey: ["ok": false, "error": "native_bridge_unavailable"]]
        context.completeRequest(returningItems: [response], completionHandler: nil)
    }
}
