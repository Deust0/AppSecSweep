package com.blackcore.appsecsweep;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.*;
import burp.api.montoya.http.message.requests.HttpRequest;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class Fake {
  public record B(byte[] b) implements ByteArray { public byte[] getBytes(){return b;} public int length(){return b.length;} }
  public record S(String host, int port, boolean secure) implements HttpService {}
  public record H(String name, String value) implements HttpHeader {}
  public record P(HttpParameterType type, String name, String value) implements ParsedHttpParameter {}
  static { burp.api.montoya.testhooks.Hooks.request = (s, r) -> new Req(s, new String(r.getBytes(), StandardCharsets.ISO_8859_1));
    burp.api.montoya.testhooks.Hooks.bytes = B::new;
    burp.api.montoya.testhooks.Hooks.url = (n,v) -> new P(HttpParameterType.URL,n,v);
    burp.api.montoya.testhooks.Hooks.body = (n,v) -> new P(HttpParameterType.BODY,n,v);
    burp.api.montoya.testhooks.Hooks.cookie = (n,v) -> new P(HttpParameterType.COOKIE,n,v);
    burp.api.montoya.testhooks.Hooks.service = a -> new S((String)a[0], (Integer)a[1], (Boolean)a[2]);
    burp.api.montoya.testhooks.Hooks.response = b -> Resp.parse(b.getBytes());
    burp.api.montoya.testhooks.Hooks.rr = RR::new; }
  public record RR(HttpRequest request, burp.api.montoya.http.message.responses.HttpResponse response) implements burp.api.montoya.http.message.HttpRequestResponse {
    public burp.api.montoya.http.message.HttpRequestResponse withAnnotations(burp.api.montoya.core.Annotations a){ return this; } }
  public record Resp(int code, List<HttpHeader> hs, String txt) implements burp.api.montoya.http.message.responses.HttpResponse {
    public short statusCode(){return (short)code;} public burp.api.montoya.core.ByteArray body(){return new B(txt.getBytes(StandardCharsets.UTF_8));}
    public String bodyToString(){return txt;} public List<HttpHeader> headers(){return hs;}
    public burp.api.montoya.core.ByteArray toByteArray(){ StringBuilder b=new StringBuilder("HTTP/1.1 "+code+" X\r\n"); for(HttpHeader h:hs) b.append(h.name()+": "+h.value()+"\r\n"); return new B((b+"\r\n"+txt).getBytes(StandardCharsets.UTF_8)); }
    static Resp parse(byte[] raw){ String s=new String(raw,StandardCharsets.UTF_8); int he=s.indexOf("\r\n\r\n"); String head=he<0?s:s.substring(0,he); String body=he<0?"":s.substring(he+4);
      String[] lines=head.split("\r\n"); int code=Integer.parseInt(lines[0].split(" ")[1]); List<HttpHeader> hs=new ArrayList<>();
      for(int i=1;i<lines.length;i++){ int c=lines[i].indexOf(':'); hs.add(new H(lines[i].substring(0,c).trim(), lines[i].substring(c+1).trim())); } return new Resp(code,hs,body); } }
  public static void init(){}

  public static class Req implements HttpRequest {
    final HttpService svc; String method, path; List<HttpHeader> hs = new ArrayList<>(); byte[] body;
    public Req(HttpService s, String iso) {
      svc = s; int he = iso.indexOf("\r\n\r\n"); String head = he<0?iso:iso.substring(0,he);
      body = he<0? new byte[0] : iso.substring(he+4).getBytes(StandardCharsets.ISO_8859_1);
      String[] lines = head.split("\r\n"); String[] fl = lines[0].split(" ");
      method = fl[0]; path = fl[1];
      for (int i=1;i<lines.length;i++){ int c=lines[i].indexOf(':'); hs.add(new H(lines[i].substring(0,c).trim(), lines[i].substring(c+1).trim())); }
    }
    Req(Req o){ svc=o.svc; method=o.method; path=o.path; hs=new ArrayList<>(o.hs); body=o.body; }
    public String raw(){ StringBuilder b=new StringBuilder(method+" "+path+" HTTP/1.1\r\n"); for(HttpHeader h:hs) b.append(h.name()).append(": ").append(h.value()).append("\r\n"); b.append("\r\n"); return b+new String(body,StandardCharsets.ISO_8859_1); }
    public String method(){return method;} public String path(){return path;}
    public String url(){return (svc.secure()?"https://":"http://")+svc.host()+path;}
    public List<HttpHeader> headers(){return hs;}
    public String headerValue(String n){ for(HttpHeader h:hs) if(h.name().equalsIgnoreCase(n)) return h.value(); return null; }
    public String bodyToString(){ return new String(body, StandardCharsets.UTF_8); }
    public ByteArray body(){ return new B(body); }
    public HttpService httpService(){return svc;}
    public ByteArray toByteArray(){ return new B(raw().getBytes(StandardCharsets.ISO_8859_1)); }
    public List<ParsedHttpParameter> parameters(){
      List<ParsedHttpParameter> l=new ArrayList<>(); int q=path.indexOf('?');
      if(q>=0) for(String kv: path.substring(q+1).split("&")) if(!kv.isEmpty()){ String[] p=kv.split("=",2); l.add(new P(HttpParameterType.URL,p[0],p.length>1?p[1]:"")); }
      String ct=String.valueOf(headerValue("Content-Type"));
      if(ct.contains("form")) for(String kv: bodyToString().split("&")) if(!kv.isEmpty()){ String[] p=kv.split("=",2); l.add(new P(HttpParameterType.BODY,p[0],p.length>1?p[1]:"")); }
      String ck=headerValue("Cookie"); if(ck!=null) for(String kv: ck.split(";")){ String[] p=kv.trim().split("=",2); l.add(new P(HttpParameterType.COOKIE,p[0],p.length>1?p[1]:"")); }
      return l; }
    Req fixCl(){ if(headerValue("Content-Length")!=null || body.length>0){ Req r=(Req)withRemovedHeader("Content-Length"); r.hs.add(new H("Content-Length", String.valueOf(body.length))); return r;} return this; }
    public HttpRequest withBody(String b){ Req r=new Req(this); r.body=b.getBytes(StandardCharsets.UTF_8); return r.fixCl(); }
    public HttpRequest withBody(ByteArray b){ Req r=new Req(this); r.body=b.getBytes(); return r.fixCl(); }
    String replaceKv(String qs, String n, String v, boolean remove){ List<String> out=new ArrayList<>(); boolean done=false;
      for(String kv: qs.split("&")){ if(!done && kv.split("=",2)[0].equals(n)){ done=true; if(!remove) out.add(n+"="+v);} else out.add(kv);} return String.join("&",out); }
    HttpRequest apply(HttpParameter p, boolean remove){ Req r=new Req(this);
      switch(p.type()){
        case URL -> { int q=path.indexOf('?'); r.path = path.substring(0,q+1)+replaceKv(path.substring(q+1),p.name(),p.value(),remove); }
        case BODY -> { return r.withBody(replaceKv(bodyToString(),p.name(),p.value(),remove)); }
        case COOKIE -> { List<String> out=new ArrayList<>(); for(String kv: headerValue("Cookie").split(";\\s*")){ if(kv.split("=",2)[0].equals(p.name())){ if(!remove) out.add(p.name()+"="+p.value()); } else out.add(kv);} return r.withHeader("Cookie", String.join("; ",out)); }
        default -> {} } return r; }
    public HttpRequest withUpdatedParameters(HttpParameter... ps){ HttpRequest r=this; for(HttpParameter p:ps) r=((Req)r).apply(p,false); return r; }
    public HttpRequest withRemovedParameters(HttpParameter... ps){ HttpRequest r=this; for(HttpParameter p:ps) r=((Req)r).apply(p,true); return r; }
    public HttpRequest withRemovedHeader(String n){ Req r=new Req(this); r.hs.removeIf(h->h.name().equalsIgnoreCase(n)); return r; }
    public HttpRequest withHeader(String n,String v){ Req r=new Req(this); for(int i=0;i<r.hs.size();i++) if(r.hs.get(i).name().equalsIgnoreCase(n)){ r.hs.set(i,new H(n,v)); return r;} r.hs.add(new H(n,v)); return r; }
    public HttpRequest withAddedHeader(String n,String v){ Req r=new Req(this); r.hs.add(new H(n,v)); return r; }
    public HttpRequest withMethod(String m){ Req r=new Req(this); r.method=m; return r; }
    public HttpRequest withPath(String p){ Req r=new Req(this); r.path=p; return r; }
  }
  public static Req req(String host, boolean https, String raw){ init(); return new Req(new S(host, https?443:80, https), new String(raw.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1)); }
}
