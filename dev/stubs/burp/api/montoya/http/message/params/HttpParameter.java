package burp.api.montoya.http.message.params;
import burp.api.montoya.testhooks.Hooks;
public interface HttpParameter { HttpParameterType type(); String name(); String value();
 static HttpParameter urlParameter(String n, String v){return Hooks.url.apply(n,v);} static HttpParameter bodyParameter(String n, String v){return Hooks.body.apply(n,v);}
 static HttpParameter cookieParameter(String n, String v){return Hooks.cookie.apply(n,v);} }
