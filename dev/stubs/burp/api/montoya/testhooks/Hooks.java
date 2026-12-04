package burp.api.montoya.testhooks;
public final class Hooks {
 public static java.util.function.Function<Object[], burp.api.montoya.http.HttpService> service;
 public static java.util.function.Function<burp.api.montoya.core.ByteArray, burp.api.montoya.http.message.responses.HttpResponse> response;
 public static java.util.function.BiFunction<burp.api.montoya.http.message.requests.HttpRequest, burp.api.montoya.http.message.responses.HttpResponse, burp.api.montoya.http.message.HttpRequestResponse> rr;
 public static java.util.function.Supplier<burp.api.montoya.http.RequestOptions> reqOpts;
 public static java.util.function.Supplier<burp.api.montoya.persistence.PersistedObject> persisted;
 public static java.util.function.BiFunction<burp.api.montoya.http.HttpService, burp.api.montoya.core.ByteArray, burp.api.montoya.http.message.requests.HttpRequest> request;
 public static java.util.function.Function<byte[], burp.api.montoya.core.ByteArray> bytes;
 public static java.util.function.BiFunction<String,String,burp.api.montoya.http.message.params.HttpParameter> url, body, cookie;
}
