package burp.api.montoya.ui;
import burp.api.montoya.ui.editor.*;
public interface UserInterface { burp.api.montoya.core.Registration registerSuiteTab(String t, java.awt.Component c);
 burp.api.montoya.core.Registration registerContextMenuItemsProvider(burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider p);
 HttpRequestEditor createHttpRequestEditor(EditorOptions... o); HttpResponseEditor createHttpResponseEditor(EditorOptions... o);
 burp.api.montoya.ui.swing.SwingUtils swingUtils(); }
