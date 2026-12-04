package burp.api.montoya.extension; public interface Extension { void setName(String n); burp.api.montoya.core.Registration registerUnloadingHandler(ExtensionUnloadingHandler h); }
