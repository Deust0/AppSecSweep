package burp.api.montoya.http.message.requests;
import burp.api.montoya.http.message.*; import burp.api.montoya.http.message.params.*; import java.util.List;
public interface HttpRequest { String method(); String url(); String path(); List<HttpHeader> headers(); String headerValue(String n); String bodyToString();
 burp.api.montoya.http.HttpService httpService();
 List<ParsedHttpParameter> parameters(); burp.api.montoya.core.ByteArray toByteArray();
 HttpRequest withBody(String b); HttpRequest withBody(burp.api.montoya.core.ByteArray b); burp.api.montoya.core.ByteArray body();
 static HttpRequest httpRequest(burp.api.montoya.http.HttpService s, burp.api.montoya.core.ByteArray r){ return burp.api.montoya.testhooks.Hooks.request.apply(s,r); } HttpRequest withUpdatedParameters(HttpParameter... p); HttpRequest withRemovedParameters(HttpParameter... p);
 HttpRequest withRemovedHeader(String n);
 HttpRequest withHeader(String n, String v); HttpRequest withAddedHeader(String n, String v); HttpRequest withMethod(String m); HttpRequest withPath(String p); }
