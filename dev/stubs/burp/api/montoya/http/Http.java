package burp.api.montoya.http; public interface Http {
 burp.api.montoya.http.message.HttpRequestResponse sendRequest(burp.api.montoya.http.message.requests.HttpRequest r);
 burp.api.montoya.http.message.HttpRequestResponse sendRequest(burp.api.montoya.http.message.requests.HttpRequest r, HttpMode m);
 burp.api.montoya.http.message.HttpRequestResponse sendRequest(burp.api.montoya.http.message.requests.HttpRequest r, RequestOptions o);
 burp.api.montoya.core.Registration registerHttpHandler(burp.api.montoya.http.handler.HttpHandler h); }
