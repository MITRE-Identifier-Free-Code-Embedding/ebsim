package ghidra.features.bsim.embedding;

import ghidra.features.bsim.embedding.config.*;
import ghidra.features.bsim.embedding.core.*;
import ghidra.features.bsim.embedding.headless.*;
import ghidra.features.bsim.embedding.model.*;
import ghidra.features.bsim.embedding.naming.*;
import ghidra.features.bsim.embedding.program.*;
import ghidra.features.bsim.embedding.source.*;
import ghidra.features.bsim.embedding.store.*;
import ghidra.features.bsim.embedding.ui.*;
import ghidra.features.bsim.embedding.util.*;


import ghidra.app.CorePluginPackage;
import ghidra.app.decompiler.component.hover.DecompilerHoverService;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;

/**
 * Public discoverable plugin class. Ghidra's plugin configuration UI displays this class name.
 */
//@formatter:off
@PluginInfo(
	category = "Search",
	description = "Adds a pseudo-C model-server workflow for embedding BSim search",
	packageName = CorePluginPackage.NAME,
	shortDescription = "Embedding BSim Search",
	servicesProvided = { DecompilerHoverService.class },
	status = PluginStatus.RELEASED)
//@formatter:on
public final class EmbeddingBSimSearchPlugin extends EmbeddingBSimPlugin {

	public EmbeddingBSimSearchPlugin(PluginTool tool) {
		super(tool);
	}
}
