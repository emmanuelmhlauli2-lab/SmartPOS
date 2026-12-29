```php
<?php

require_once __DIR__ . "/auth_check.php";

// Administrators only
if ($_SESSION["role"] !== "admin") {
    http_response_code(403);
    exit("Access denied. Administrators only.");
}

// Get business name
$business_name = "SmartPOS";

$settings = $conn->query(
    "SELECT business_name FROM business_settings LIMIT 1"
);

if ($settings && $settings->num_rows > 0) {
    $business = $settings->fetch_assoc();
    $business_name = $business["business_name"];
}

// Search filters
$search = trim($_GET["search"] ?? "");
$action = trim($_GET["action"] ?? "");

// Pagination settings
$per_page = 20;

$page = filter_var(
    $_GET["page"] ?? 1,
    FILTER_VALIDATE_INT
);

if ($page === false || $page < 1) {
    $page = 1;
}

// Allowed activity types
$actions = [
    "Login",
    "Logout",
    "Test",
    "Sale",
    "Product Added",
    "Product Updated",
    "Product Deleted",
    "Stock Adjustment",
    "Expense Added",
    "Return",
    "User Created",
    "User Activated",
    "User Deactivated"
];

// Validate action filter
if ($action !== "" && !in_array($action, $actions, true)) {
    $action = "";
}

// Build search conditions
$where = " WHERE 1=1 ";

$params = [];
$types = "";

if ($search !== "") {

    $where .= " AND (al.username LIKE ? OR al.description LIKE ?)";

    $keyword = "%" . $search . "%";

    $params[] = $keyword;
    $params[] = $keyword;

    $types .= "ss";
}

if ($action !== "") {

    $where .= " AND al.action = ?";

    $params[] = $action;

    $types .= "s";
}

// Count matching activities
$count_sql = "
    SELECT COUNT(*) AS total
    FROM activity_logs al
    $where
";

$count_stmt = $conn->prepare($count_sql);

if (!empty($params)) {
    $count_stmt->bind_param($types, ...$params);
}

$count_stmt->execute();

$count_result = $count_stmt->get_result();

$total_activities = (int)$count_result->fetch_assoc()["total"];

$count_stmt->close();

// Calculate pagination
$total_pages = max(1, (int)ceil($total_activities / $per_page));

if ($page > $total_pages) {
    $page = $total_pages;
}

$offset = ($page - 1) * $per_page;

// Fetch activities with branch information
$sql = "
    SELECT
        al.log_id,
        al.username,
        al.action,
        al.description,
        al.ip_address,
        al.activity_date,
        al.branch_id,
        b.branch_name

    FROM activity_logs al

    LEFT JOIN branches b
        ON al.branch_id = b.branch_id

    $where

    ORDER BY al.activity_date DESC, al.log_id DESC

    LIMIT ? OFFSET ?
";

$stmt = $conn->prepare($sql);

// Add pagination parameters
$query_params = $params;
$query_types = $types . "ii";

$query_params[] = $per_page;
$query_params[] = $offset;

$stmt->bind_param($query_types, ...$query_params);

$stmt->execute();

$result = $stmt->get_result();

// Build pagination URL
$query_string = [];

if ($search !== "") {
    $query_string["search"] = $search;
}

if ($action !== "") {
    $query_string["action"] = $action;
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>SmartPOS - Activity Logs</title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f4f6f9;
            margin: 0;
            padding: 20px;
        }

        .container {
            max-width: 1250px;
            margin: auto;
            background: white;
            padding: 25px;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }

        h1 {
            color: #222;
        }

        .summary {
            background: #e8f0fe;
            padding: 15px;
            margin-bottom: 20px;
            border-radius: 6px;
        }

        form {
            margin-bottom: 20px;
        }

        input, select, button {
            padding: 10px;
            margin: 5px;
        }

        button {
            background: #007bff;
            color: white;
            border: none;
            cursor: pointer;
            border-radius: 4px;
        }

        button:hover {
            background: #0056b3;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }

        th, td {
            padding: 12px;
            border: 1px solid #ddd;
            text-align: left;
            font-size: 14px;
        }

        th {
            background: #343a40;
            color: white;
        }

        tr:nth-child(even) {
            background: #f2f2f2;
        }

        .back {
            display: inline-block;
            margin-bottom: 20px;
            text-decoration: none;
            background: #343a40;
            color: white;
            padding: 10px 15px;
            border-radius: 5px;
        }

        .action {
            font-weight: bold;
        }

        .pagination {
            margin-top: 25px;
            text-align: center;
        }

        .pagination a,
        .pagination span {
            display: inline-block;
            padding: 9px 13px;
            margin: 3px;
            text-decoration: none;
            border-radius: 4px;
            background: #e9ecef;
            color: #333;
        }

        .pagination .active {
            background: #007bff;
            color: white;
        }

        .pagination .disabled {
            color: #999;
            background: #f2f2f2;
        }

        .table-wrapper {
            overflow-x: auto;
        }

    </style>

</head>

<body>

<div class="container">

    <a class="back" href="dashboard.php">
        ← Back to Dashboard
    </a>

    <h1>
        <?php echo htmlspecialchars($business_name); ?> - Activity Logs
    </h1>

    <p>
        Monitor activities performed by administrators, branch managers
        and cashiers.
    </p>

    <div class="summary">

        <strong>Matching Activities:</strong>

        <?php echo number_format($total_activities); ?>

    </div>

    <h3>Search Activities</h3>

    <form method="GET" action="activity_logs.php">

        <input
            type="text"
            name="search"
            placeholder="Search username or description"
            value="<?php echo htmlspecialchars($search); ?>"
        >

        <select name="action">

            <option value="">All Activities</option>

            <?php foreach ($actions as $item): ?>

                <option
                    value="<?php echo htmlspecialchars($item); ?>"
                    <?php echo ($action === $item) ? "selected" : ""; ?>
                >
                    <?php echo htmlspecialchars($item); ?>
                </option>

            <?php endforeach; ?>

        </select>

        <button type="submit">
            Search
        </button>

        <a href="activity_logs.php">
            Clear Filters
        </a>

    </form>

    <h3>Recorded Activities</h3>

    <div class="table-wrapper">

        <table>

            <thead>

                <tr>
                    <th>Log ID</th>
                    <th>User</th>
                    <th>Branch</th>
                    <th>Action</th>
                    <th>Description</th>
                    <th>IP Address</th>
                    <th>Date and Time</th>
                </tr>

            </thead>

            <tbody>

                <?php if ($result->num_rows > 0): ?>

                    <?php while ($row = $result->fetch_assoc()): ?>

                        <tr>

                            <td>
                                <?php echo (int)$row["log_id"]; ?>
                            </td>

                            <td>
                                <?php echo htmlspecialchars($row["username"] ?? "Unknown"); ?>
                            </td>

                            <td>
                                <?php
                                echo htmlspecialchars(
                                    $row["branch_name"] ?? (
                                        $row["branch_id"] === null
                                        ? "Head Office / Admin"
                                        : "Branch ID " . (int)$row["branch_id"]
                                    )
                                );
                                ?>
                            </td>

                            <td class="action">
                                <?php echo htmlspecialchars($row["action"] ?? ""); ?>
                            </td>

                            <td>
                                <?php echo htmlspecialchars($row["description"] ?? ""); ?>
                            </td>

                            <td>
                                <?php echo htmlspecialchars($row["ip_address"] ?? ""); ?>
                            </td>

                            <td>
                                <?php echo htmlspecialchars($row["activity_date"] ?? ""); ?>
                            </td>

                        </tr>

                    <?php endwhile; ?>

                <?php else: ?>

                    <tr>

                        <td colspan="7" style="text-align:center;">
                            No activities found.
                        </td>

                    </tr>

                <?php endif; ?>

            </tbody>

        </table>

    </div>

    <!-- Pagination -->

    <?php if ($total_pages > 1): ?>

        <div class="pagination">

            <?php if ($page > 1): ?>

                <?php
                $previous_query = $query_string;
                $previous_query["page"] = $page - 1;
                ?>

                <a href="?<?php echo htmlspecialchars(http_build_query($previous_query)); ?>">
                    Previous
                </a>

            <?php else: ?>

                <span class="disabled">
                    Previous
                </span>

            <?php endif; ?>


            <span class="active">
                Page <?php echo $page; ?> of <?php echo $total_pages; ?>
            </span>


            <?php if ($page < $total_pages): ?>

                <?php
                $next_query = $query_string;
                $next_query["page"] = $page + 1;
                ?>

                <a href="?<?php echo htmlspecialchars(http_build_query($next_query)); ?>">
                    Next
                </a>

            <?php else: ?>

                <span class="disabled">
                    Next
                </span>

            <?php endif; ?>

        </div>

    <?php endif; ?>

</div>

</body>
</html>

<?php

$stmt->close();

$conn->close();

?>
```