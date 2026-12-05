<?php

use App\Http\Controllers\AuditController;
use Illuminate\Support\Facades\Route;

Route::get('/', [AuditController::class, 'index'])->name('home');
Route::post('/auditorias', [AuditController::class, 'store'])->name('auditoria.store');
Route::get('/auditorias/{projeto}/relatorio', [AuditController::class, 'exportReport'])->name('auditoria.export');
Route::get('/auditorias/{projeto}/relatorio/visual', [AuditController::class, 'viewReport'])->name('auditoria.report.view');

require __DIR__.'/settings.php';
