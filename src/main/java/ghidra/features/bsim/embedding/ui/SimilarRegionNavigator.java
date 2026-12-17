package ghidra.features.bsim.embedding.ui;

import java.util.List;
import java.util.Optional;

import ghidra.features.bsim.embedding.ui.CodeDisplayStyler.HighlightedRegion;

/**
 * Steps through highlighted similar-region pairs in the order given, wrapping at both ends.
 * {@link CodeDisplayStyler#applySimilarRegionHighlights} supplies them top to bottom. Holds no UI
 * state.
 */
public class SimilarRegionNavigator {

	private final List<HighlightedRegion> regions;
	private int index = -1;

	public SimilarRegionNavigator(List<HighlightedRegion> regions) {
		this.regions = List.copyOf(regions);
	}

	public static SimilarRegionNavigator empty() {
		return new SimilarRegionNavigator(List.of());
	}

	public int count() {
		return regions.size();
	}

	/** Zero-based index of the current region, or -1 when none is selected. */
	public int currentIndex() {
		return index;
	}

	public Optional<HighlightedRegion> current() {
		return index < 0 ? Optional.empty() : Optional.of(regions.get(index));
	}

	public Optional<HighlightedRegion> next() {
		if (regions.isEmpty()) {
			return Optional.empty();
		}
		index = (index + 1) % regions.size();
		return current();
	}

	public Optional<HighlightedRegion> previous() {
		if (regions.isEmpty()) {
			return Optional.empty();
		}
		index = index <= 0 ? regions.size() - 1 : index - 1;
		return current();
	}

	public String positionLabel() {
		if (regions.isEmpty()) {
			return "No similar regions";
		}
		return "Region " + (index + 1) + " of " + regions.size();
	}
}
