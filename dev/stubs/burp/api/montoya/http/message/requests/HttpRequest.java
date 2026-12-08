package burp.api.montoya.http.message.requests;
import burp.api.montoya.http.message.*; import burp.api.montoya.http.message.params.*; import java.util.List;
public interface HttpRequest { String method(); String url(); String path(); List<HttpHeader> headers(); String headerValue(String n); String bodyToString();
 burp.api.montoya.http.HttpService httpService();
 List<ParsedHttpParameter> parameters(); burp.api.montoya.core.ByteArray toByteArray();
 HttpRequest withBody(String b); HttpRequest withBody(burp.api.montoya.core.ByteArray b); burp.api.montoya.core.ByteArray body();
 static HttpRequest httpRequest(String raw){ return burp.api.montoya.testhooks.Hooks.request.apply(burp.api.montoya.http.HttpService.httpService("localhost", 80, false), burp.api.montoya.core.ByteArray.byteArray(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
 static HttpRequest httpRequest(burp.api.montoya.http.HttpService s, String raw){ return burp.api.montoya.testhooks.Hooks.request.apply(s, burp.api.montoya.core.ByteArray.byteArray(raw.getBytes(java.nio.charset.StandardCharsets.UTF_8))); }
 static HttpRequest httpRequest(burp.api.montoya.http.HttpService s, burp.api.montoya.core.ByteArray r){ return burp.api.montoya.testhooks.Hooks.request.apply(s,r); } HttpRequest withUpdatedParameters(HttpParameter... p); HttpRequest withRemovedParameters(HttpParameter... p);
 HttpRequest withRemovedHeader(String n);
 default String pathWithoutQuery() { String p = path(); int q = p.indexOf('?'); return q < 0 ? p : p.substring(0, q); }
 default boolean hasHeader(String n) { return headerValue(n) != null; }
 HttpRequest withHeader(String n, String v); HttpRequest withAddedHeader(String n, String v); HttpRequest withMethod(String m); HttpRequest withPath(String p); }
