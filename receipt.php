```php
<?php

require_once __DIR__ . "/auth_check.php";
require_once __DIR__ . "/db_connect.php";

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
header("Pragma: no-cache");

function e($value) {
    return htmlspecialchars((string)$value, ENT_QUOTES, "UTF-8");
}

$is_admin = ($_SESSION["role"] === "admin");
$branch_id = (int)($_SESSION["branch_id"] ?? 0);

$sale_id = filter_input(INPUT_GET, "sale_id", FILTER_VALIDATE_INT);

if (!$sale_id || $sale_id <= 0) {
    http_response_code(400);
    exit("Invalid receipt number.");
}

try {

    // Get business settings
    $business_result = $conn->query(
        "SELECT * FROM business_settings LIMIT 1"
    );

    $business = $business_result->fetch_assoc();

    if (!$business) {
        exit("Please configure your business settings first.");
    }

    // Get sale, cashier and payment details.
    // Non-admin users can only access their own branch.
    $sql = "
        SELECT
            sales.sale_id,
            sales.sale_date,
            sales.total_amount,
            sales.branch_id,
            users.full_name,
            payments.payment_method,
            payments.amount_paid
        FROM sales
        JOIN users ON sales.user_id = users.user_id
        JOIN payments ON sales.sale_id = payments.sale_id
        WHERE sales.sale_id = ?
    ";

    if (!$is_admin) {
        $sql .= " AND sales.branch_id = ?";
    }

    $stmt = $conn->prepare($sql);

    if ($is_admin) {
        $stmt->bind_param("i", $sale_id);
    } else {
        $stmt->bind_param("ii", $sale_id, $branch_id);
    }

    $stmt->execute();
    $result = $stmt->get_result();

    if ($result->num_rows !== 1) {
        http_response_code(404);
        exit("Receipt not found or you do not have permission to view it.");
    }

    $sale = $result->fetch_assoc();
    $stmt->close();

    // Get purchased products
    $stmt = $conn->prepare("
        SELECT
            products.product_name,
            sale_items.quantity,
            sale_items.unit_price,
            sale_items.subtotal
        FROM sale_items
        JOIN products ON sale_items.product_id = products.product_id
        WHERE sale_items.sale_id = ?
    ");

    $stmt->bind_param("i", $sale_id);
    $stmt->execute();

    $items = $stmt->get_result();

    $currency = $business["currency"] ?? "USD";

} catch (Throwable $e) {

    error_log("SmartPOS receipt error: " . $e->getMessage());

    http_response_code(500);
    exit("Unable to load this receipt. Please try again.");

}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Sales Receipt - SmartPOS</title>

    <style>

        body {
            font-family: Arial, sans-serif;
            background: #f2f4f7;
        }

        .receipt {
            background: white;
            width: 350px;
            max-width: calc(100% - 30px);
            margin: 30px auto;
            padding: 25px;
            border: 1px solid #ccc;
            box-sizing: border-box;
        }

        .logo {
            text-align: center;
            margin-bottom: 15px;
        }

        .logo img {
            width: 120px;
            max-height: 120px;
            object-fit: contain;
        }

        h2, h3, p {
            text-align: center;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }

        th, td {
            padding: 8px 3px;
            border-bottom: 1px solid #ddd;
            text-align: left;
        }

        .total {
            font-weight: bold;
            font-size: 18px;
        }

        button, a {
            display: inline-block;
            padding: 10px 15px;
            margin: 10px 3px;
            text-decoration: none;
            border: none;
            cursor: pointer;
        }

        button {
            background: #17365d;
            color: white;
        }

        a {
            background: #555;
            color: white;
        }

        @media print {

            body {
                background: white;
            }

            .receipt {
                border: none;
                margin: 0 auto;
            }

            .no-print {
                display: none;
            }

        }

    </style>

</head>

<body>

<div class="receipt">

    <?php if (
        !empty($business["logo"]) &&
        is_file(__DIR__ . "/" . $business["logo"])
    ) { ?>

        <div class="logo">

            <img
                src="<?php echo e($business["logo"]); ?>"
                alt="Business Logo"
            >

        </div>

    <?php } ?>

    <h2>
        <?php echo e($business["business_name"]); ?>
    </h2>

    <p>
        <?php echo e($business["business_address"]); ?>
    </p>

    <p>
        Phone: <?php echo e($business["phone_number"] ?? ""); ?>
    </p>

    <h3>POINT OF SALE RECEIPT</h3>

    <hr>

    <p>
        <strong>Sale ID:</strong>
        <?php echo (int)$sale["sale_id"]; ?>
    </p>

    <p>
        <strong>Date:</strong>
        <?php echo e($sale["sale_date"]); ?>
    </p>

    <p>
        <strong>Cashier:</strong>
        <?php echo e($sale["full_name"]); ?>
    </p>

    <hr>

    <table>

        <tr>
            <th>Product</th>
            <th>Qty</th>
            <th>Price</th>
            <th>Total</th>
        </tr>

        <?php while ($item = $items->fetch_assoc()) { ?>

            <tr>

                <td><?php echo e($item["product_name"]); ?></td>

                <td><?php echo (int)$item["quantity"]; ?></td>

                <td>
                    <?php
                    echo e($currency) . " " .
                        number_format((float)$item["unit_price"], 2);
                    ?>
                </td>

                <td>
                    <?php
                    echo e($currency) . " " .
                        number_format((float)$item["subtotal"], 2);
                    ?>
                </td>

            </tr>

        <?php } ?>

    </table>

    <hr>

    <p class="total">

        Total Paid:

        <?php
        echo e($currency) . " " .
            number_format((float)$sale["amount_paid"], 2);
        ?>

    </p>

    <p>
        <strong>Payment Method:</strong>
        <?php echo e($sale["payment_method"]); ?>
    </p>

    <hr>

    <p>Thank you for shopping with us!</p>

    <p>Have a nice day.</p>

    <div class="no-print">

        <button onclick="window.print()">
            Print Receipt
        </button>

        <a href="sales.php">
            New Sale
        </a>

    </div>

</div>

</body>
</html>

<?php

$stmt->close();
$conn->close();

?>
```