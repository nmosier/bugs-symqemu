void *build_and_push_path_constraint(CPUArchState *env, void *arg1_expr, void *arg2_expr, uint32_t comparison_operator, uint8_t is_taken);
void *build_and_push_path_constraint_with_concrete(CPUArchState *env,
                                                    uint64_t c1, void *arg1_expr,
                                                    uint64_t c2, void *arg2_expr,
                                                    uint32_t comparison_operator,
                                                    uint8_t result_bits);
target_ulong get_pc(CPUArchState *env);
target_ulong sym_constraint_pc(CPUArchState *env);
void *sym_rotate_left(void *arg1_expr, void *arg2_expr);
void *sym_rotate_right(void *arg1_expr, void *arg2_expr);
