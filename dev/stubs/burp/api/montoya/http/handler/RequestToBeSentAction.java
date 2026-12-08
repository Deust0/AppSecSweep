package burp.api.montoya.http.handler; public interface RequestToBeSentAction { burp.api.montoya.http.message.requests.HttpRequest request();
 static RequestToBeSentAction continueWith(burp.api.montoya.http.message.requests.HttpRequest r) { return () -> r; }
 static RequestToBeSentAction continueWith(burp.api.montoya.http.message.requests.HttpRequest r, burp.api.montoya.core.Annotations a) { return () -> r; } }
