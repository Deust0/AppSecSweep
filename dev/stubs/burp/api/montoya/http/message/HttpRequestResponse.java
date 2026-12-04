package burp.api.montoya.http.message;
public interface HttpRequestResponse { burp.api.montoya.http.message.requests.HttpRequest request(); burp.api.montoya.http.message.responses.HttpResponse response();
 HttpRequestResponse withAnnotations(burp.api.montoya.core.Annotations a);
 static HttpRequestResponse httpRequestResponse(burp.api.montoya.http.message.requests.HttpRequest q, burp.api.montoya.http.message.responses.HttpResponse r){ return burp.api.montoya.testhooks.Hooks.rr.apply(q, r); } }
