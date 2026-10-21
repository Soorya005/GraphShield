import angr
import networkx as nx
import time
import json
from pathlib import Path

from src.cfg.validator import validate_cfg


def get_instruction_data(project, node):
    """
    Extract instruction-level information from an angr CFG node.

    Returns:
        dict containing instruction count and mnemonic information.
    """

    instruction_mnemonics = []
    instruction_count = 0

    try:
        block = project.factory.block(
            node.addr,
            size=node.size
        )

        for instruction in block.capstone.insns:
            instruction_count += 1
            instruction_mnemonics.append(
                instruction.mnemonic
            )

    except Exception:
        # Some CFG nodes may not correspond to
        # a directly recoverable basic block.
        pass

    return {
        "instruction_count": instruction_count,
        "mnemonics": instruction_mnemonics
    }


def get_function_information(node):
    """
    Extract function membership information from an angr CFG node.
    """

    function_address = None
    function_name = None

    try:
        if node.function_address is not None:
            function_address = node.function_address
    except AttributeError:
        pass

    try:
        if node.function_address is not None:
            function = node.cfg.project.kb.functions.get(
                node.function_address,
                None
            )

            if function is not None:
                function_name = function.name

    except Exception:
        pass

    return {
        "function_address": (
            hex(function_address)
            if function_address is not None
            else None
        ),
        "function_name": function_name
    }


def extract_cfg(file_path: str, output_path: str):
    """
    Extract a Control Flow Graph from a PE executable
    using angr CFGFast.

    Rich metadata is preserved for later:

        - graph reduction
        - node feature extraction
        - GraphSAGE
        - GNNExplainer

    Parameters
    ----------
    file_path : str
        Path to the executable.

    output_path : str
        Path where the CFG JSON will be saved.

    Returns
    -------
    dict
        Extracted CFG information and statistics.
    """

    file_path = Path(file_path)
    output_path = Path(output_path)

    # ---------------------------------------------------------
    # Validate input
    # ---------------------------------------------------------

    if not file_path.exists():
        raise FileNotFoundError(
            f"File not found: {file_path}"
        )

    print(f"[+] Loading executable: {file_path.name}")

    # ---------------------------------------------------------
    # Load executable
    # ---------------------------------------------------------

    project_start = time.perf_counter()

    project = angr.Project(
        str(file_path),
        auto_load_libs=False
    )

    project_load_time = (
        time.perf_counter() - project_start
    )

    print(
        f"[+] Project loaded in "
        f"{project_load_time:.2f} seconds"
    )

    # ---------------------------------------------------------
    # CFG extraction
    # ---------------------------------------------------------

    print("[+] Running CFGFast...")

    cfg_start = time.perf_counter()

    cfg = project.analyses.CFGFast(
        normalize=True
    )

    cfg_analysis_time = (
        time.perf_counter() - cfg_start
    )

    # ---------------------------------------------------------
    # Create NetworkX graph
    # ---------------------------------------------------------

    graph = nx.DiGraph()

    # Track duplicate addresses.
    # This allows us to detect whether multiple angr
    # CFG nodes map to the same address.
    address_to_nodes = {}

    for node in cfg.graph.nodes():

        address = node.addr

        address_to_nodes.setdefault(
            address,
            []
        ).append(node)

    duplicate_address_count = sum(
        1
        for nodes in address_to_nodes.values()
        if len(nodes) > 1
    )

    # ---------------------------------------------------------
    # Add nodes and metadata
    # ---------------------------------------------------------

    node_metadata = {}

    for node in cfg.graph.nodes():

        address = node.addr

        instruction_data = get_instruction_data(
            project,
            node
        )

        # Function information
        function_address = None
        function_name = None

        try:
            function_address = node.function_address
        except AttributeError:
            pass

        try:
            if function_address is not None:

                function = project.kb.functions.get(
                    function_address,
                    None
                )

                if function is not None:
                    function_name = function.name

        except Exception:
            pass

        # Determine whether angr has hooked this address.
        try:
            is_hooked = project.is_hooked(address)
        except Exception:
            is_hooked = False

        graph.add_node(
            address,

            address_hex=hex(address),

            size=node.size,

            instruction_count=(
                instruction_data["instruction_count"]
            ),

            mnemonics=(
                instruction_data["mnemonics"]
            ),

            function_address=(
                hex(function_address)
                if function_address is not None
                else None
            ),

            function_name=function_name,

            is_hooked=is_hooked
        )

        node_metadata[address] = {
            "address": hex(address),

            "size": node.size,

            "instruction_count": (
                instruction_data["instruction_count"]
            ),

            "mnemonics": (
                instruction_data["mnemonics"]
            ),

            "function_address": (
                hex(function_address)
                if function_address is not None
                else None
            ),

            "function_name": function_name,

            "is_hooked": is_hooked
        }

    # ---------------------------------------------------------
    # Add edges
    # ---------------------------------------------------------

    edge_metadata = []

    for source, target, data in cfg.graph.edges(
        data=True
    ):

        source_address = source.addr
        target_address = target.addr

        jumpkind = data.get(
            "jumpkind",
            None
        )

        graph.add_edge(
            source_address,
            target_address,

            jumpkind=jumpkind
        )

        edge_metadata.append(
            {
                "source": source_address,

                "target": target_address,

                "jumpkind": jumpkind
            }
        )

    # ---------------------------------------------------------
    # Graph statistics
    # ---------------------------------------------------------

    num_nodes = graph.number_of_nodes()
    num_edges = graph.number_of_edges()

    entry_point = project.entry

    # Number of connected components
    if num_nodes > 0:

        connected_components = list(
            nx.weakly_connected_components(graph)
        )

        num_components = len(
            connected_components
        )

        largest_component_size = max(
            len(component)
            for component in connected_components
        )

        largest_component_fraction = (
            largest_component_size / num_nodes
        )

    else:

        num_components = 0
        largest_component_size = 0
        largest_component_fraction = 0.0

    # ---------------------------------------------------------
    # Entry point reachability
    # ---------------------------------------------------------

    if entry_point in graph:

        reachable_nodes = nx.descendants(
            graph,
            entry_point
        )

        reachable_nodes.add(entry_point)

        reachable_node_count = len(
            reachable_nodes
        )

        entry_point_reachability = (
            reachable_node_count / num_nodes
            if num_nodes > 0
            else 0.0
        )

    else:

        reachable_node_count = 0
        entry_point_reachability = 0.0

    # ---------------------------------------------------------
    # Self-loop statistics
    # ---------------------------------------------------------

    self_loop_edges = list(
        nx.selfloop_edges(graph)
    )

    self_loop_count = len(
        self_loop_edges
    )

    # ---------------------------------------------------------
    # Hooked node statistics
    # ---------------------------------------------------------

    hooked_nodes = [

        node_id

        for node_id, data
        in graph.nodes(data=True)

        if data.get(
            "is_hooked",
            False
        )
    ]

    hooked_node_count = len(
        hooked_nodes
    )

    # ---------------------------------------------------------
    # Validation
    # ---------------------------------------------------------

    validation = validate_cfg(
        graph
    )

    # ---------------------------------------------------------
    # Print validation information
    # ---------------------------------------------------------

    print()
    print("========== CFG VALIDATION ==========")

    print(
        f"Valid                    : "
        f"{validation['valid']}"
    )

    print(
        f"Connected components    : "
        f"{num_components}"
    )

    print(
        f"Largest component       : "
        f"{largest_component_size} nodes"
    )

    print(
        f"Largest component ratio : "
        f"{largest_component_fraction:.4f}"
    )

    print(
        f"Entry reachable nodes   : "
        f"{reachable_node_count}"
    )

    print(
        f"Entry reachability      : "
        f"{entry_point_reachability:.4f}"
    )

    print(
        f"Self-loops              : "
        f"{self_loop_count}"
    )

    print(
        f"Hooked nodes             : "
        f"{hooked_node_count}"
    )

    print(
        f"Duplicate addresses     : "
        f"{duplicate_address_count}"
    )

    print("====================================")

    # ---------------------------------------------------------
    # JSON representation
    # ---------------------------------------------------------

    graph_data = {

        "file": file_path.name,

        "entry_point": hex(
            entry_point
        ),

        "num_nodes": num_nodes,

        "num_edges": num_edges,

        "timing": {

            "project_load_seconds": round(
                project_load_time,
                4
            ),

            "cfg_analysis_seconds": round(
                cfg_analysis_time,
                4
            ),

            "total_seconds": round(
                project_load_time
                + cfg_analysis_time,
                4
            )
        },

        "quality": {

            "connected_components": (
                num_components
            ),

            "largest_component_size": (
                largest_component_size
            ),

            "largest_component_fraction": round(
                largest_component_fraction,
                6
            ),

            "reachable_node_count": (
                reachable_node_count
            ),

            "entry_point_reachability": round(
                entry_point_reachability,
                6
            ),

            "self_loop_count": (
                self_loop_count
            ),

            "hooked_node_count": (
                hooked_node_count
            ),

            "duplicate_address_count": (
                duplicate_address_count
            )
        },

        "validation": validation,

        # -----------------------------------------------------
        # Node information
        # -----------------------------------------------------

        "nodes": [

            node_data

            for node_data
            in node_metadata.values()

        ],

        # -----------------------------------------------------
        # Edge information
        # -----------------------------------------------------

        "edges": edge_metadata
    }

    # ---------------------------------------------------------
    # Create output directory
    # ---------------------------------------------------------

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # ---------------------------------------------------------
    # Save JSON
    # ---------------------------------------------------------

    with open(
        output_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            graph_data,
            file,
            indent=2
        )

    # ---------------------------------------------------------
    # Final summary
    # ---------------------------------------------------------

    print()
    print("========== CFG SUMMARY ==========")

    print(
        f"File            : "
        f"{file_path.name}"
    )

    print(
        f"Nodes           : "
        f"{num_nodes}"
    )

    print(
        f"Edges           : "
        f"{num_edges}"
    )

    print(
        f"Entry point     : "
        f"{hex(entry_point)}"
    )

    print(
        f"Project load    : "
        f"{project_load_time:.2f} seconds"
    )

    print(
        f"CFG analysis    : "
        f"{cfg_analysis_time:.2f} seconds"
    )

    print(
        f"Total time      : "
        f"{project_load_time + cfg_analysis_time:.2f} seconds"
    )

    print(
        f"Saved to        : "
        f"{output_path}"
    )

    print("=================================")

    return graph_data