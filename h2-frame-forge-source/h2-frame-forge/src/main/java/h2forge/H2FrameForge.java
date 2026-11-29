package h2forge;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * H2 Frame Forge - low-level HTTP/2 frame crafting for Burp Suite.
 *
 * Integrates as a message-editor tab ("HTTP/2 Frames") that appears inside
 * Repeater / Proxy whenever the request is HTTP/2 - the same way JWT Editor
 * shows its tab when a JWT is present. The tab decomposes the request into
 * editable raw frames and sends them over the extension's OWN HTTP/2 socket.
 *
 * Why its own socket and not Repeater's Send button: Burp's HTTP/2 engine and
 * the Montoya API only expose the normalized HTTP/1-style request, so anything
 * handed back to Repeater is re-framed and loses custom Type/Flags/Length.
 * Sending over our own connection is the only way to put arbitrary frames on
 * the wire. (A standalone suite tab is also registered for free-form crafting.)
 */
public class H2FrameForge implements BurpExtension {

    private MontoyaApi api;
    private ForgePanel suitePanel;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("H2 Frame Forge");

        SwingUtilities.invokeLater(() -> {
            suitePanel = new ForgePanel();
            api.userInterface().registerSuiteTab("H2 Frame Forge", suitePanel);
        });

        // The Repeater/Proxy-integrated editor tab (the main feature).
        api.userInterface().registerHttpRequestEditorProvider(new H2EditorProvider());

        // Optional convenience: push a request into the standalone suite tab.
        api.userInterface().registerContextMenuItemsProvider(new MenuProvider());

        api.logging().logToOutput("H2 Frame Forge loaded - 'HTTP/2 Frames' tab appears on HTTP/2 requests.");
    }

    // =====================================================================
    //  Message-editor tab, shown inside Repeater/Proxy for HTTP/2 requests
    // =====================================================================
    private class H2EditorProvider implements HttpRequestEditorProvider {
        @Override
        public ExtensionProvidedHttpRequestEditor provideHttpRequestEditor(EditorCreationContext ctx) {
            return new H2FramesEditor();
        }
    }

    private class H2FramesEditor implements ExtensionProvidedHttpRequestEditor {
        private final ForgePanel panel = new ForgePanel();
        private HttpRequestResponse current;

        @Override
        public String caption() {
            return "HTTP/2 Frames";
        }

        @Override
        public Component uiComponent() {
            return panel;
        }

        @Override
        public Selection selectedData() {
            return null;
        }

        @Override
        public boolean isModified() {
            return false; // we never change the request Burp itself sends
        }

        @Override
        public HttpRequest getRequest() {
            return current != null ? current.request() : HttpRequest.httpRequest();
        }

        @Override
        public void setRequestResponse(HttpRequestResponse requestResponse) {
            this.current = requestResponse;
            try {
                panel.prefill(requestResponse.request());
            } catch (Exception e) {
                api.logging().logToError("prefill failed: " + e.getMessage());
            }
        }

        /**
         * Show the tab when the request's first line ends with "HTTP/2"
         * (e.g. "GET / HTTP/2") - i.e. the request is going out over HTTP/2.
         * We rebuild the first line from Burp's parsed fields; httpVersion() is
         * the version token of that line.
         */
        @Override
        public boolean isEnabledFor(HttpRequestResponse requestResponse) {
            try {
                HttpRequest req = requestResponse.request();
                String firstLine = (req.method() + " " + req.path() + " " + req.httpVersion()).trim();
                return firstLine.toUpperCase(java.util.Locale.ROOT).endsWith("HTTP/2");
            } catch (Exception e) {
                return false;
            }
        }
    }

    // =====================================================================
    //  Context menu -> push into the standalone suite tab (optional)
    // =====================================================================
    private class MenuProvider implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            JMenuItem item = new JMenuItem("Send to H2 Frame Forge (suite tab)");
            item.addActionListener(e -> {
                HttpRequest req = null;
                if (event.messageEditorRequestResponse().isPresent()) {
                    req = event.messageEditorRequestResponse().get().requestResponse().request();
                } else if (!event.selectedRequestResponses().isEmpty()) {
                    req = event.selectedRequestResponses().get(0).request();
                }
                if (req != null && suitePanel != null) {
                    suitePanel.prefill(req);
                }
            });
            List<Component> items = new ArrayList<>();
            items.add(item);
            return items;
        }
    }
}
