<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\AuditController;



Route::middleware(['auth', 'verified'])->group(function () {
    Route::inertia('dashboard', 'Dashboard')->name('dashboard');
});

Route::get('/', [AuditController::class, 'index'])->name('home');
Route::post('/auditorias', [AuditController::class, 'store'])->name('auditoria.store');
Route::get('/auditorias/{projeto}/relatorio', [AuditController::class, 'exportReport'])->name('auditoria.export');

require __DIR__.'/settings.php';
