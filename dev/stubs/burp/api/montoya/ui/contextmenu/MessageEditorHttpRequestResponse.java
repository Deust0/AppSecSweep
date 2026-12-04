package burp.api.montoya.ui.contextmenu; public interface MessageEditorHttpRequestResponse {
 enum SelectionContext { REQUEST, RESPONSE }
 burp.api.montoya.http.message.HttpRequestResponse requestResponse(); SelectionContext selectionContext();
 java.util.Optional<burp.api.montoya.core.Range> selectionOffsets(); }
