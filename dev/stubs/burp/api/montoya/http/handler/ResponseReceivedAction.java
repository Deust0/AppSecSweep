package burp.api.montoya.http.handler; public interface ResponseReceivedAction { burp.api.montoya.http.message.responses.HttpResponse response();
 static ResponseReceivedAction continueWith(burp.api.montoya.http.message.responses.HttpResponse r) { return () -> r; }
 static ResponseReceivedAction continueWith(burp.api.montoya.http.message.responses.HttpResponse r, burp.api.montoya.core.Annotations a) { return () -> r; } }
