package burp.api.montoya.ui.contextmenu; public interface ContextMenuItemsProvider { default java.util.List<java.awt.Component> provideMenuItems(ContextMenuEvent e){ return java.util.List.of(); } }
