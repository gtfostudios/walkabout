<?php

declare(strict_types=1);

use App\Core\Router;
use WalkaboutExt\WebAnalytics\AnalyticsController;

// All Web Analytics routes require authentication; admin or `web_analytics_admin`
// privilege enforcement and CSRF checks are handled inside AnalyticsController.
Router::get('/admin/analytics', [AnalyticsController::class, 'index'], ['auth']);
Router::post('/admin/analytics/settings', [AnalyticsController::class, 'saveSettings'], ['auth']);
Router::post('/admin/analytics/refresh', [AnalyticsController::class, 'refresh'], ['auth']);
