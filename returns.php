<?php

// ==========================================
// SMARTPOS SALES RETURNS SECURITY
// ==========================================

ini_set("display_errors", "0");
error_reporting(E_ALL);

// Verify login, current account status and branch.
require_once __DIR__ . "/auth_check.php";


// ==========================================
// USER PERMISSIONS
// ==========================================

$user_id = (int)$_SESSION["user_id"];

$role = $_SESSION["role"] ?? "";

$is_admin = ($role === "admin");

$allowed_roles = [
    "admin",
    "branch_manager",
    "cashier"
];

if (!in_array($role, $allowed_roles, true)) {
    http_response_code(403);
    exit("Access denied. You cannot process sales returns.");
}

$branch_id = (int)($_SESSION["branch_id"] ?? 0);

$currency = "USD";

$message = "";
$error = "";


// ==========================================
// CSRF PROTECTION
// ==========================================

if (
    empty($_SESSION["csrf_token"]) ||
    !is_string($_SESSION["csrf_token"])
) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}


// ==========================================
// BUSINESS CURRENCY
// ==========================================

$settings = $conn->query(
    "SELECT currency
     FROM business_settings
     LIMIT 1"
);

if ($settings && $settings->num_rows > 0) {
    $currency = $settings->fetch_assoc()["currency"];
}


// ==========================================
// PROCESS CUSTOMER RETURN
// ==========================================

if (
    $_SERVER["REQUEST_METHOD"] === "POST" &&
    isset($_POST["process_return"])
) {

    $submitted_token = $_POST["csrf_token"] ?? "";

    if (
        !is_string($submitted_token) ||
        !hash_equals($_SESSION["csrf_token"], $submitted_token)
    ) {

        http_response_code(403);

        $error = "Security verification failed. Please reload the page.";

    } else {

        $sale_id = filter_var(
            $_POST["sale_id"] ?? null,
            FILTER_VALIDATE_INT
        );

        $raw_reason = $_POST["reason"] ?? "";

        $reason = is_string($raw_reason)
            ? trim($raw_reason)
            : "";

        $refund_method = $_POST["refund_method"] ?? "";

        $quantities = $_POST["quantity"] ?? [];

        $allowed_methods = [
            "cash",
            "mobile_money",
            "card"
        ];


        // ==================================
        // VALIDATE RETURN INFORMATION
        // ==================================

        if (
            $sale_id === false ||
            $sale_id <= 0 ||
            $reason === "" ||
            strlen($reason) > 255 ||
            !in_array($refund_method, $allowed_methods, true) ||
            !is_array($quantities)
        ) {

            $error = "Please provide valid return information.";

        } else {

            $transaction_started = false;

            try {

                // ==================================
                // START TRANSACTION
                // ==================================

                $conn->begin_transaction();

                $transaction_started = true;


                // ==================================
                // LOCK ORIGINAL SALE
                // ==================================

                $stmt = $conn->prepare(
                    "SELECT sale_id, branch_id
                     FROM sales
                     WHERE sale_id = ?
                     FOR UPDATE"
                );

                if (!$stmt) {
                    throw new RuntimeException(
                        "Could not prepare sale verification."
                    );
                }

                $stmt->bind_param("i", $sale_id);

                $stmt->execute();

                $sale_result = $stmt->get_result();

                $original_sale = $sale_result->fetch_assoc();

                $stmt->close();

                if (!$original_sale) {

                    throw new DomainException(
                        "Sale not found."
                    );

                }

                $sale_branch_id = (int)$original_sale["branch_id"];

                if ($sale_branch_id <= 0) {

                    throw new DomainException(
                        "This sale does not have a valid branch."
                    );

                }


                // ==================================
                // BRANCH AUTHORIZATION
                // ==================================

                if (
                    !$is_admin &&
                    $sale_branch_id !== $branch_id
                ) {

                    throw new DomainException(
                        "You are not allowed to process returns for this sale."
                    );

                }


                // ==================================
                // GET ORIGINAL SALE ITEMS
                // ==================================

                // Group products so that a product
                // appearing on multiple sale lines
                // cannot be refunded twice.

                $stmt = $conn->prepare(
                    "SELECT
                        product_id,
                        SUM(quantity) AS quantity,
                        CASE
                            WHEN SUM(quantity) > 0
                            THEN SUM(quantity * unit_price) / SUM(quantity)
                            ELSE 0
                        END AS unit_price

                     FROM sale_items

                     WHERE sale_id = ?

                     GROUP BY product_id"
                );

                if (!$stmt) {
                    throw new RuntimeException(
                        "Could not prepare sale item retrieval."
                    );
                }

                $stmt->bind_param("i", $sale_id);

                $stmt->execute();

                $original_items = $stmt->get_result();

                $refund_total = 0;

                $return_data = [];


                // ==================================
                // VALIDATE RETURN QUANTITIES
                // ==================================

                while ($item = $original_items->fetch_assoc()) {

                    $product_id = (int)$item["product_id"];

                    $original_quantity = (int)$item["quantity"];

                    $unit_price = (float)$item["unit_price"];

                    $raw_quantity = $quantities[$product_id] ?? "0";

                    if (!is_scalar($raw_quantity)) {

                        throw new DomainException(
                            "Invalid return quantity."
                        );

                    }

                    $return_quantity = filter_var(
                        $raw_quantity,
                        FILTER_VALIDATE_INT
                    );

                    if (
                        $return_quantity === false ||
                        $return_quantity < 0
                    ) {

                        throw new DomainException(
                            "Invalid return quantity."
                        );

                    }

                    if ($return_quantity === 0) {
                        continue;
                    }


                    // ==================================
                    // CHECK PREVIOUS RETURNS
                    // ==================================

                    $check = $conn->prepare(
                        "SELECT
                            COALESCE(SUM(ri.quantity), 0)
                            AS returned_quantity

                         FROM return_items ri

                         INNER JOIN sales_returns sr
                            ON ri.return_id = sr.return_id

                         WHERE sr.sale_id = ?
                         AND ri.product_id = ?"
                    );

                    if (!$check) {
                        throw new RuntimeException(
                            "Could not prepare previous return verification."
                        );
                    }

                    $check->bind_param(
                        "ii",
                        $sale_id,
                        $product_id
                    );

                    $check->execute();

                    $returned_result = $check->get_result();

                    $returned_quantity = (int)(
                        $returned_result->fetch_assoc()["returned_quantity"]
                    );

                    $check->close();


                    // ==================================
                    // CHECK REMAINING QUANTITY
                    // ==================================

                    $remaining = (
                        $original_quantity -
                        $returned_quantity
                    );

                    if ($remaining < 0) {

                        throw new RuntimeException(
                            "Invalid historical return quantities."
                        );

                    }

                    if ($return_quantity > $remaining) {

                        throw new DomainException(
                            "You cannot return more than the remaining quantity for product ID " .
                            $product_id . "."
                        );

                    }


                    // ==================================
                    // CALCULATE REFUND
                    // ==================================

                    $subtotal = round(
                        $return_quantity * $unit_price,
                        2
                    );

                    $refund_total += $subtotal;


                    $return_data[] = [
                        "product_id" => $product_id,
                        "quantity" => $return_quantity,
                        "unit_price" => $unit_price,
                        "subtotal" => $subtotal
                    ];

                }

                $stmt->close();


                if (empty($return_data)) {

                    throw new DomainException(
                        "Please select at least one product to return."
                    );

                }

                $refund_total = round($refund_total, 2);

                if (!is_finite($refund_total) || $refund_total <= 0) {

                    throw new DomainException(
                        "The calculated refund amount is invalid."
                    );

                }


                // ==================================
                // CREATE RETURN RECORD
                // ==================================

                $stmt = $conn->prepare(
                    "INSERT INTO sales_returns
                    (
                        sale_id,
                        user_id,
                        total_refund,
                        refund_method,
                        reason
                    )

                    VALUES (?, ?, ?, ?, ?)"
                );

                if (!$stmt) {
                    throw new RuntimeException(
                        "Could not prepare return record."
                    );
                }

                $stmt->bind_param(
                    "iidss",
                    $sale_id,
                    $user_id,
                    $refund_total,
                    $refund_method,
                    $reason
                );

                $stmt->execute();

                $return_id = $conn->insert_id;

                $stmt->close();


                // ==================================
                // SAVE RETURN ITEMS AND RESTORE STOCK
                // ==================================

                foreach ($return_data as $item) {


                    // ----------------------------------
                    // SAVE RETURNED PRODUCT
                    // ----------------------------------

                    $stmt = $conn->prepare(
                        "INSERT INTO return_items
                        (
                            return_id,
                            product_id,
                            quantity,
                            unit_price,
                            subtotal
                        )

                        VALUES (?, ?, ?, ?, ?)"
                    );

                    if (!$stmt) {
                        throw new RuntimeException(
                            "Could not prepare returned product record."
                        );
                    }

                    $stmt->bind_param(
                        "iiidd",
                        $return_id,
                        $item["product_id"],
                        $item["quantity"],
                        $item["unit_price"],
                        $item["subtotal"]
                    );

                    $stmt->execute();

                    $stmt->close();


                    // ----------------------------------
                    // RESTORE ORIGINAL BRANCH STOCK
                    // ----------------------------------

                    // Prevent signed integer overflow.

                    $maximum_current_stock =
                        2147483647 - $item["quantity"];

                    $stmt = $conn->prepare(
                        "UPDATE branch_stock

                         SET quantity = quantity + ?

                         WHERE branch_id = ?
                         AND product_id = ?
                         AND quantity <= ?"
                    );

                    if (!$stmt) {
                        throw new RuntimeException(
                            "Could not prepare branch stock restoration."
                        );
                    }

                    $stmt->bind_param(
                        "iiii",
                        $item["quantity"],
                        $sale_branch_id,
                        $item["product_id"],
                        $maximum_current_stock
                    );

                    $stmt->execute();

                    if ($stmt->affected_rows !== 1) {

                        $stmt->close();

                        throw new DomainException(
                            "Could not restore stock. The branch stock record may be missing or the quantity may be too large."
                        );

                    }

                    $stmt->close();

                }


                // ==================================
                // RECORD ACTIVITY
                // ==================================

                require_once __DIR__ . "/activity_log.php";

                // Main Owner can process returns for any branch.
                // Cashiers and managers use their assigned branch.

                $activity_branch_id = $is_admin
                    ? $sale_branch_id
                    : null;

                $logged = logActivity(
                    $conn,
                    "Return",
                    "Processed return #" .
                    $return_id .
                    " for sale #" .
                    $sale_id .
                    ". Refund: " .
                    $currency .
                    " " .
                    number_format($refund_total, 2) .
                    ". Method: " .
                    $refund_method .
                    ". Reason: " .
                    $reason,
                    $activity_branch_id
                );

                if (!$logged) {

                    throw new RuntimeException(
                        "Could not record return activity."
                    );

                }


                // ==================================
                // COMMIT TRANSACTION
                // ==================================

                $conn->commit();

                $transaction_started = false;


                // Rotate CSRF token.

                $_SESSION["csrf_token"] =
                    bin2hex(random_bytes(32));


                // Redirect after successful return.

                header(
                    "Location: returns.php?sale_id=" .
                    $sale_id .
                    "&success=1"
                );

                exit();

            }


            // ==================================
            // HANDLE VALIDATION ERRORS
            // ==================================

            catch (DomainException $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                $error = $e->getMessage();

            }


            // ==================================
            // HANDLE SYSTEM ERRORS
            // ==================================

            catch (Throwable $e) {

                if ($transaction_started) {
                    $conn->rollback();
                }

                error_log(
                    "SmartPOS return processing error: " .
                    $e->getMessage()
                );

                $error =
                    "Return processing failed. Please try again.";

            }

        }

    }

}


// ==========================================
// SUCCESS MESSAGE
// ==========================================

if (
    isset($_GET["success"]) &&
    $_GET["success"] === "1"
) {

    $message =
        "Return processed successfully. Stock has been updated.";

}


// ==========================================
// SEARCH FOR SALE
// ==========================================

$sale = null;

$sale_items = [];

$raw_search_id = $_GET["sale_id"]
    ?? $_POST["sale_id"]
    ?? null;

$search_sale_id = filter_var(
    $raw_search_id,
    FILTER_VALIDATE_INT
);


if (
    $search_sale_id !== false &&
    $search_sale_id !== null &&
    $search_sale_id > 0
) {

    // ==================================
    // ADMIN CAN SEARCH ALL BRANCHES
    // ==================================

    if ($is_admin) {

        $stmt = $conn->prepare(
            "SELECT
                s.sale_id,
                s.sale_date,
                s.total_amount,
                s.branch_id,
                b.branch_name,
                u.full_name,
                u.username

             FROM sales s

             INNER JOIN users u
                ON s.user_id = u.user_id

             INNER JOIN branches b
                ON s.branch_id = b.branch_id

             WHERE s.sale_id = ?"
        );

        if ($stmt) {
            $stmt->bind_param("i", $search_sale_id);
        }

    }

    // ==================================
    // BRANCH USERS CAN ONLY SEARCH
    // THEIR OWN BRANCH
    // ==================================

    else {

        $stmt = $conn->prepare(
            "SELECT
                s.sale_id,
                s.sale_date,
                s.total_amount,
                s.branch_id,
                b.branch_name,
                u.full_name,
                u.username

             FROM sales s

             INNER JOIN users u
                ON s.user_id = u.user_id

             INNER JOIN branches b
                ON s.branch_id = b.branch_id

             WHERE s.sale_id = ?
             AND s.branch_id = ?"
        );

        if ($stmt) {

            $stmt->bind_param(
                "ii",
                $search_sale_id,
                $branch_id
            );

        }

    }


    if (!$stmt) {

        error_log("Sale search query preparation failed.");

        $error = "Unable to search for the sale.";

    } else {

        $stmt->execute();

        $sale_result = $stmt->get_result();

        if ($sale_result->num_rows > 0) {

            $sale = $sale_result->fetch_assoc();

            $stmt->close();


            // ==================================
            // GET PURCHASED PRODUCTS
            // AND PREVIOUS RETURNS
            // ==================================

            $stmt = $conn->prepare(
                "SELECT
                    si.product_id,

                    p.product_name,

                    SUM(si.quantity) AS quantity,

                    CASE
                        WHEN SUM(si.quantity) > 0
                        THEN SUM(si.quantity * si.unit_price)
                             / SUM(si.quantity)
                        ELSE 0
                    END AS unit_price,

                    COALESCE(
                        r.returned_quantity,
                        0
                    ) AS returned_quantity

                 FROM sale_items si

                 INNER JOIN products p
                    ON si.product_id = p.product_id

                 LEFT JOIN (

                    SELECT
                        sr.sale_id,
                        ri.product_id,
                        SUM(ri.quantity) AS returned_quantity

                    FROM sales_returns sr

                    INNER JOIN return_items ri
                        ON sr.return_id = ri.return_id

                    GROUP BY
                        sr.sale_id,
                        ri.product_id

                 ) r

                    ON r.sale_id = si.sale_id
                    AND r.product_id = si.product_id

                 WHERE si.sale_id = ?

                 GROUP BY
                    si.product_id,
                    p.product_name,
                    r.returned_quantity"
            );

            if (!$stmt) {

                error_log("Sale item query preparation failed.");

                $error = "Unable to retrieve sale products.";

            } else {

                $stmt->bind_param(
                    "i",
                    $search_sale_id
                );

                $stmt->execute();

                $items_result = $stmt->get_result();

                while ($row = $items_result->fetch_assoc()) {

                    $sale_items[] = $row;

                }

                $stmt->close();

            }

        } else {

            $error = "No sale found with that ID.";

            $stmt->close();

        }

    }

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>Sales Returns - SmartPOS</title>

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            font-family: Arial, sans-serif;
            background: #f4f6f9;
            margin: 0;
            padding: 25px;
        }

        .container {
            max-width: 1100px;
            margin: auto;
            background: white;
            padding: 25px;
            border-radius: 8px;
        }

        h1, h2 {
            color: #17365d;
        }

        input, select, button {
            padding: 10px;
            margin: 5px 0;
        }

        input[type="number"] {
            width: 90px;
        }

        button {
            background: #17365d;
            color: white;
            border: none;
            cursor: pointer;
            border-radius: 4px;
            padding: 12px 20px;
        }

        button:hover {
            background: #24558c;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }

        th, td {
            border: 1px solid #ddd;
            padding: 12px;
            text-align: left;
        }

        th {
            background: #17365d;
            color: white;
        }

        .success {
            background: #d4edda;
            padding: 12px;
            color: #155724;
            border-radius: 5px;
        }

        .error {
            background: #f8d7da;
            padding: 12px;
            color: #721c24;
            border-radius: 5px;
        }

        .sale-info {
            background: #eef3f8;
            padding: 15px;
            margin-top: 20px;
            border-radius: 5px;
        }

        .back {
            display: inline-block;
            margin-bottom: 20px;
            color: #17365d;
        }

        .table-wrapper {
            overflow-x: auto;
        }

        @media(max-width: 650px) {

            body {
                padding: 10px;
            }

            .container {
                padding: 15px;
            }

            table {
                font-size: 12px;
                min-width: 650px;
            }

            th, td {
                padding: 7px;
            }

        }

    </style>

</head>

<body>

<div class="container">

    <a class="back" href="dashboard.php">
        &larr; Back to Dashboard
    </a>

    <h1>SmartPOS - Sales Returns</h1>

    <p>
        Search for a previous sale and process customer returns.
    </p>


    <?php if ($message !== "") { ?>

        <div class="success">
            <?php
            echo htmlspecialchars(
                $message,
                ENT_QUOTES,
                "UTF-8"
            );
            ?>
        </div>

    <?php } ?>


    <?php if ($error !== "") { ?>

        <div class="error">
            <?php
            echo htmlspecialchars(
                $error,
                ENT_QUOTES,
                "UTF-8"
            );
            ?>
        </div>

    <?php } ?>


    <!-- SEARCH SALE -->

    <h2>Find a Sale</h2>

    <form method="GET">

        <label>Enter Sale ID:</label>

        <input
            type="number"
            name="sale_id"
            min="1"
            value="<?php
            echo $search_sale_id ? (int)$search_sale_id : "";
            ?>"
            required
        >

        <button type="submit">
            Search Sale
        </button>

    </form>


    <?php if ($sale) { ?>


        <!-- SALE INFORMATION -->

        <div class="sale-info">

            <h2>Sale Information</h2>

            <p>
                <strong>Sale ID:</strong>
                <?php echo (int)$sale["sale_id"]; ?>
            </p>

            <p>
                <strong>Branch:</strong>
                <?php
                echo htmlspecialchars(
                    $sale["branch_name"],
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>
            </p>

            <p>
                <strong>Cashier:</strong>

                <?php
                echo htmlspecialchars(
                    $sale["full_name"] ?: $sale["username"],
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>

            </p>

            <p>
                <strong>Date:</strong>

                <?php
                echo htmlspecialchars(
                    $sale["sale_date"],
                    ENT_QUOTES,
                    "UTF-8"
                );
                ?>

            </p>

            <p>
                <strong>Total Amount:</strong>

                <?php
                echo htmlspecialchars(
                    $currency,
                    ENT_QUOTES,
                    "UTF-8"
                );

                echo " " . number_format(
                    (float)$sale["total_amount"],
                    2
                );
                ?>

            </p>

        </div>


        <!-- PURCHASED PRODUCTS -->

        <h2>Products Purchased</h2>

        <?php if (!empty($sale_items)) { ?>

            <form method="POST">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php
                    echo htmlspecialchars(
                        $_SESSION["csrf_token"],
                        ENT_QUOTES,
                        "UTF-8"
                    );
                    ?>"
                >

                <input
                    type="hidden"
                    name="sale_id"
                    value="<?php echo (int)$sale["sale_id"]; ?>"
                >


                <div class="table-wrapper">

                    <table>

                        <tr>

                            <th>Product</th>
                            <th>Purchased</th>
                            <th>Already Returned</th>
                            <th>Remaining</th>
                            <th>Unit Price</th>
                            <th>Return Quantity</th>

                        </tr>


                        <?php foreach ($sale_items as $item) {

                            $remaining = (
                                (int)$item["quantity"] -
                                (int)$item["returned_quantity"]
                            );

                        ?>

                            <tr>

                                <td>
                                    <?php
                                    echo htmlspecialchars(
                                        $item["product_name"],
                                        ENT_QUOTES,
                                        "UTF-8"
                                    );
                                    ?>
                                </td>

                                <td>
                                    <?php
                                    echo (int)$item["quantity"];
                                    ?>
                                </td>

                                <td>
                                    <?php
                                    echo (int)$item["returned_quantity"];
                                    ?>
                                </td>

                                <td>
                                    <?php echo $remaining; ?>
                                </td>

                                <td>

                                    <?php
                                    echo htmlspecialchars($currency) . " " .
                                         number_format(
                                             (float)$item["unit_price"],
                                             2
                                         );
                                    ?>

                                </td>

                                <td>

                                    <input
                                        type="number"
                                        name="quantity[<?php
                                        echo (int)$item["product_id"];
                                        ?>]"
                                        min="0"
                                        max="<?php echo $remaining; ?>"
                                        value="0"
                                        <?php
                                        echo $remaining <= 0
                                            ? "disabled"
                                            : "";
                                        ?>
                                    >

                                </td>

                            </tr>

                        <?php } ?>

                    </table>

                </div>


                <h2>Return Details</h2>

                <label>Reason for Return:</label>

                <br>

                <input
                    type="text"
                    name="reason"
                    maxlength="255"
                    required
                    style="width:90%;"
                    placeholder="Example: Damaged product"
                >

                <br><br>

                <label>Refund Method:</label>

                <br>

                <select name="refund_method" required>

                    <option value="">Select Refund Method</option>

                    <option value="cash">Cash</option>

                    <option value="mobile_money">
                        Mobile Money
                    </option>

                    <option value="card">Card</option>

                </select>

                <br><br>

                <button
                    type="submit"
                    name="process_return"
                    onclick="return confirm('Are you sure you want to process this return?');"
                >
                    Process Return
                </button>

            </form>

        <?php } else { ?>

            <p>No products were found for this sale.</p>

        <?php } ?>

    <?php } ?>

</div>

</body>
</html>

<?php
$conn->close();
?>