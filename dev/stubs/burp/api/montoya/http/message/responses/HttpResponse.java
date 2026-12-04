package burp.api.montoya.http.message.responses;
public interface HttpResponse { short statusCode(); burp.api.montoya.core.ByteArray body(); String bodyToString(); burp.api.montoya.core.ByteArray toByteArray();
 java.util.List<burp.api.montoya.http.message.HttpHeader> headers();
 static HttpResponse httpResponse(burp.api.montoya.core.ByteArray b){ return burp.api.montoya.testhooks.Hooks.response.apply(b); } }
